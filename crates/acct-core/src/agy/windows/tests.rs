use std::{
    cell::{Cell, RefCell},
    fs,
};

use tempfile::TempDir;

use super::*;
use super::{UNIFIED_CLI_PATH as TOKEN_PATH, UNIFIED_DESKTOP_PATH as JETSKI_TOKEN_PATH};
use crate::{
    agy::{has_pending_tx, read_tx_summary, slots},
    vault::encode_json,
};

const OLD: &str = "outgoing-refresh";
const ROTATED: &str = "outgoing-refresh-rotated-on-exit";
const NEW: &str = "selected-refresh";
const INSTALL_DIR: &str = r"C:\Users\fixture\AppData\Local\Programs\antigravity";

#[derive(Default)]
struct MockCredStore {
    blob: RefCell<Option<Vec<u8>>>,
    reads: Cell<usize>,
    writes: Cell<usize>,
    deletes: Cell<usize>,
    wrong_read: Cell<usize>,
    wrong_after_write: Cell<usize>,
    wrong_next_read: Cell<bool>,
    fail_write: Cell<usize>,
    drift_after_write: Cell<usize>,
    drift_file: RefCell<Option<(std::path::PathBuf, Vec<u8>)>>,
    session_unavailable: Cell<bool>,
    forbid_wcm: Cell<bool>,
}

impl WindowsCredStore for MockCredStore {
    fn read(&self, target: &str) -> Result<Option<Vec<u8>>, CoreError> {
        assert!(
            !self.forbid_wcm.get(),
            "file-only operation attempted WCM access"
        );
        assert_eq!(target, CREDENTIAL_TARGET);
        self.reads.set(self.reads.get() + 1);
        if self.session_unavailable.get() {
            return Err(CoreError::AgyCredentialSessionUnavailable);
        }
        if self.reads.get() == self.wrong_read.get() || self.wrong_next_read.replace(false) {
            return Ok(Some(credential_blob(&token("wrong-read-back")).unwrap()));
        }
        Ok(self.blob.borrow().clone())
    }

    fn write(&self, target: &str, blob: &[u8]) -> Result<(), CoreError> {
        assert!(
            !self.forbid_wcm.get(),
            "file-only operation attempted WCM access"
        );
        assert_eq!(target, CREDENTIAL_TARGET);
        validate_cred_blob(blob)?;
        self.writes.set(self.writes.get() + 1);
        if self.writes.get() == self.fail_write.get() {
            return Err(CoreError::CommandFailed(
                "Injected Credential Manager write failure".into(),
            ));
        }
        self.blob.replace(Some(blob.to_vec()));
        if self.writes.get() == self.wrong_after_write.get() {
            self.wrong_next_read.set(true);
        }
        if self.writes.get() == self.drift_after_write.get() {
            if let Some((path, bytes)) = self.drift_file.borrow().as_ref() {
                atomic_write(path, bytes)?;
            }
        }
        Ok(())
    }

    fn delete(&self, target: &str) -> Result<(), CoreError> {
        assert!(
            !self.forbid_wcm.get(),
            "file-only operation attempted WCM access"
        );
        assert_eq!(target, CREDENTIAL_TARGET);
        self.deletes.set(self.deletes.get() + 1);
        self.blob.replace(None);
        Ok(())
    }
}

#[derive(Default)]
struct MockProcesses<'a> {
    running: RefCell<Vec<WindowsProcessInfo>>,
    terminated: RefCell<Vec<u32>>,
    on_exit: Option<&'a dyn Fn(u32)>,
    respawn: Option<(u64, WindowsProcessInfo)>,
    keep_alive: bool,
    now: Cell<u64>,
    cli_image_generation: Cell<u64>,
}

impl WindowsProcessControl for MockProcesses<'_> {
    fn list_processes(&self) -> Result<Vec<WindowsProcessInfo>, CoreError> {
        let mut running = self.running.borrow().clone();
        if let Some((time, process)) = &self.respawn {
            if self.now.get() >= *time {
                running.push(process.clone());
            }
        }
        Ok(running)
    }

    fn reviewed_cli_image(
        &self,
        writers: &[WindowsProcessInfo],
    ) -> Result<ReviewedCliImage, CoreError> {
        let path = r"C:\tools\agy.exe";
        if writers.is_empty()
            || writers
                .iter()
                .any(|p| !p.image_path.eq_ignore_ascii_case(path))
        {
            return Err(unverified_cli_image());
        }
        let mut generation = [0; 32];
        generation[..8].copy_from_slice(&self.cli_image_generation.get().to_be_bytes());
        Ok(ReviewedCliImage {
            path: path.into(),
            generation,
            changed_at: 1,
        })
    }

    fn terminate(&self, target: &WindowsStopTarget) -> Result<(), CoreError> {
        let pid = target.process.pid;
        let raw = self.list_processes()?;
        if !raw.iter().any(|p| p.pid == pid) {
            return Ok(());
        }
        if !stop_target_matches(target, &raw) {
            return Err(CoreError::blocked("Synthetic process generation changed"));
        }
        if let Some(expected) = &target.reviewed_cli {
            if self.reviewed_cli_image(std::slice::from_ref(&target.process))? != *expected {
                return Err(unverified_cli_image());
            }
        }
        self.terminated.borrow_mut().push(pid);
        if !self.keep_alive {
            self.running
                .borrow_mut()
                .retain(|process| process.pid != pid);
            if let Some(on_exit) = self.on_exit {
                on_exit(pid);
            }
        }
        Ok(())
    }

    fn sleep(&self, duration: Duration) {
        self.now.set(self.now.get() + duration.as_millis() as u64);
    }

    fn now_millis(&self) -> u64 {
        self.now.get()
    }
}

fn recover_with(
    paths: &Paths,
    cred_store: &dyn WindowsCredStore,
) -> Result<RecoverData, CoreError> {
    recover_with_mode(
        paths,
        cred_store,
        StorageMode::Keyring,
        || ConfiguredFileMode::Disabled,
        &MockProcesses::default(),
    )
}

fn token(refresh: &str) -> AgyOAuthTokenFile {
    parse_cli_token(
        &serde_json::to_vec(&json!({
            "auth_method": "consumer",
            "id_token_email": "test@example.test",
            "id_token": "header.eyJzdWIiOiIxMjMifQ.signature",
            "token": { "refresh_token": refresh, "access_token": "access" },
        }))
        .unwrap(),
    )
    .unwrap()
}

fn process(pid: u32, parent_pid: u32, name: &str, image_path: &str) -> WindowsProcessInfo {
    WindowsProcessInfo {
        pid,
        creation_time: u64::from(pid) + 1,
        parent_pid,
        name: name.into(),
        image_path: image_path.into(),
    }
}

fn desktop() -> WindowsProcessInfo {
    process(
        10,
        1,
        "Antigravity.exe",
        &format!(r"{INSTALL_DIR}\Antigravity.exe"),
    )
}

fn language_server(pid: u32, parent_pid: u32) -> WindowsProcessInfo {
    process(
        pid,
        parent_pid,
        "language_server_windows_x64.exe",
        &format!(
            r"{INSTALL_DIR}\resources\app\extensions\antigravity\bin\language_server_windows_x64.exe"
        ),
    )
}

fn unrelated_language_server(parent_pid: u32) -> WindowsProcessInfo {
    process(
        13,
        parent_pid,
        "language_server_windows_x64.exe",
        r"C:\Temp\antigravity\language_server_windows_x64.exe",
    )
}

fn independent_agy() -> WindowsProcessInfo {
    process(20, 1, "agy.exe", r"C:\tools\agy.exe")
}

#[test]
fn independent_windows_health_refuses_unclassified_related_writer() {
    let unknown = unrelated_language_server(1);
    let (rows, service) = health_from_inventory(Ok(vec![unknown.clone()]), true);
    assert!(rows.is_empty() && service.is_none());
    let (legacy, _) = health_from_inventory(Ok(vec![unknown.clone()]), false);
    assert_eq!(legacy.len(), 3);
    assert!(legacy.iter().all(|row| !row.running));

    // A known process alongside a writer we cannot classify is still
    // incomplete evidence, not a usable partial process inventory.
    assert!(health_from_inventory(Ok(vec![desktop(), unknown]), true)
        .0
        .is_empty());
    let (known, service) =
        health_from_inventory(Ok(vec![desktop(), language_server(11, 10)]), true);
    assert_eq!(known.len(), 3);
    assert!(service.unwrap().running);
    assert_eq!(known[0].pids, vec![10]);
    assert_eq!(known[1].pids, vec![11]);
    let (idle, service) = health_from_inventory(Ok(vec![]), true);
    assert_eq!(idle.len(), 3);
    assert!(idle.iter().all(|row| !row.running));
    assert!(!service.unwrap().running);
}

struct Fixture {
    _dir: TempDir,
    paths: Paths,
    cred: MockCredStore,
    old_active: ActiveAgyRecord,
    target_id: String,
    old_cred: Vec<u8>,
    old_jetski: Vec<u8>,
    old_cli: Vec<u8>,
}

impl Fixture {
    fn new() -> Self {
        Self::with_target(token(NEW))
    }

    fn with_target(target: AgyOAuthTokenFile) -> Self {
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let paths = Paths::from_dirs(dir.path().join("home"), dir.path().join("data"), None, None);
        let original = token(OLD);
        let import_path = dir.path().join("import.json");
        let old_cred = credential_blob(&original).unwrap();
        atomic_write(&import_path, &old_cred).unwrap();
        slots::import(&paths, &import_path, Some("account")).unwrap();
        // The fixture imports two independent input files. Replacing the first
        // input in place is not part of any Windows switch/recovery scenario.
        let next_import = dir.path().join("next-import.json");
        atomic_write(&next_import, &credential_blob(&target).unwrap()).unwrap();
        slots::import(&paths, &next_import, None).unwrap();

        let store = AgyStore::new(&paths);
        let _lock = store.lock_clear().unwrap();
        let mut vault = store.load().unwrap();
        let old_jetski = serde_json::to_vec_pretty(&original).unwrap();
        let mut old_cli = old_cred.clone();
        old_cli.push(b'\n');
        let old_slot = vault
            .credentials
            .iter()
            .find(|slot| slot.refresh_hash == refresh_hash(&original))
            .unwrap();
        let old_active = ActiveAgyRecord::new(old_slot, &original, &old_cred);
        vault.active = Some(old_active.clone());
        store.save(&vault).unwrap();
        let target_id = vault
            .credentials
            .iter()
            .find(|slot| slot.refresh_hash == refresh_hash(&target) && slot.token_payload == target)
            .unwrap()
            .credential_id
            .clone();
        atomic_write(&paths.gemini_dir().join(JETSKI_TOKEN_PATH), &old_jetski).unwrap();
        atomic_write(&paths.gemini_dir().join(TOKEN_PATH), &old_cli).unwrap();
        let cred = MockCredStore {
            blob: RefCell::new(Some(old_cred.clone())),
            ..Default::default()
        };
        Self {
            _dir: dir,
            paths,
            cred,
            old_active,
            target_id,
            old_cred,
            old_jetski,
            old_cli,
        }
    }

    fn switch(
        &self,
        processes: &MockProcesses<'_>,
        force: bool,
        dry_run: bool,
    ) -> Result<SwitchData, CoreError> {
        switch_with(
            &self.paths,
            &self.target_id,
            force,
            dry_run,
            &self.cred,
            processes,
        )
    }

    fn file(&self, path: &str) -> Option<Vec<u8>> {
        read_bytes(&self.paths.gemini_dir().join(path), true).unwrap()
    }

    fn writeback(&self, bytes: &[u8]) {
        self.cred.blob.replace(Some(bytes.to_vec()));
        for path in [JETSKI_TOKEN_PATH, TOKEN_PATH] {
            atomic_write(&self.paths.gemini_dir().join(path), bytes).unwrap();
        }
    }

    fn assert_live_token(&self, bytes: &[u8]) {
        assert_eq!(self.cred.blob.borrow().as_deref(), Some(bytes));
        assert_eq!(self.file(JETSKI_TOKEN_PATH).as_deref(), Some(bytes));
        assert_eq!(self.file(TOKEN_PATH).as_deref(), Some(bytes));
    }

    fn assert_restored(&self) {
        assert_eq!(
            self.cred.blob.borrow().as_deref(),
            Some(self.old_cred.as_slice())
        );
        assert_eq!(
            self.file(JETSKI_TOKEN_PATH).as_deref(),
            Some(self.old_jetski.as_slice())
        );
        assert_eq!(
            self.file(TOKEN_PATH).as_deref(),
            Some(self.old_cli.as_slice())
        );
        assert!(
            AgyStore::new(&self.paths).load().unwrap().active.as_ref() == Some(&self.old_active)
        );
        assert!(!has_pending_tx(&self.paths.data_dir).unwrap());
    }

    fn journal(&self, mode: StorageMode, phase: AgyTxPhase) -> WindowsSwitchJournal {
        let store = AgyStore::new(&self.paths);
        let original = current_image(&store, &self.cred, mode).unwrap();
        let vault = store.load().unwrap();
        let (_, target) = vault.resolve_switch_target(&self.target_id).unwrap();
        let bytes = serde_json::to_vec(&target.token_payload).unwrap();
        let encoded = STANDARD.encode(&bytes);
        let mut app = original.app.clone();
        if let Some(keys) = app.as_mut() {
            keys[0] = SavedAppStorageValue::Present(json!(target.token_payload.id_token_email));
            keys[1] = SavedAppStorageValue::Present(json!(if target.token_payload.is_business() {
                "true"
            } else {
                "false"
            }));
        }
        WindowsSwitchJournal {
            platform: mode.journal_platform().into(),
            phase,
            root: resolved_path(&self.paths.data_dir).unwrap(),
            gemini: resolved_path(&self.paths.gemini_dir()).unwrap(),
            app_path: self
                .paths
                .agy_app_storage_path()
                .as_deref()
                .map(resolved_path)
                .transpose()
                .unwrap(),
            original: original.clone(),
            rollback: original,
            target: WindowsImage {
                native: [
                    (mode == StorageMode::Keyring).then(|| encoded.clone()),
                    Some(encoded.clone()),
                    Some(encoded),
                ],
                active: Some(ActiveAgyRecord::new(target, &target.token_payload, &bytes)),
                app,
            },
            intermediate: vec![],
        }
    }
}

fn token_with_size(size: usize) -> AgyOAuthTokenFile {
    let mut token = token(NEW);
    token.token.access_token.clear();
    let base = serde_json::to_vec(&token).unwrap().len();
    // The credential limit counts UTF-8 bytes and includes the JSON fields.
    token.token.access_token = "é".repeat((size - base) / 2);
    if !(size - base).is_multiple_of(2) {
        token.token.access_token.push('x');
    }
    token
}

#[test]
fn validates_compact_utf8_blob_at_2560_bytes_before_write() {
    let cred = MockCredStore::default();
    let fits = token_with_size(MAX_CRED_BLOB_BYTES);
    let bytes = credential_blob(&fits).unwrap();
    assert_eq!(bytes.len(), 2560);
    assert!(serde_json::to_vec_pretty(&fits).unwrap().len() > 2560);
    write_and_verify_cred(&cred, &bytes, &refresh_hash(&fits)).unwrap();

    let oversized = token_with_size(MAX_CRED_BLOB_BYTES + 1);
    let oversized_bytes = serde_json::to_vec(&oversized).unwrap();
    assert_eq!(oversized_bytes.len(), 2561);
    for blob in [oversized_bytes.as_slice(), &[0xff]] {
        assert!(matches!(
            write_and_verify_cred(&cred, blob, &refresh_hash(&fits)),
            Err(CoreError::InvalidConfig(_))
        ));
    }
    assert_eq!(cred.writes.get(), 1);
    assert_eq!(cred.reads.get(), 1);

    let fixture = Fixture::new();
    let store = AgyStore::new(&fixture.paths);
    let mut vault = store.load().unwrap();
    vault.update_token(&fixture.target_id, oversized).unwrap();
    store.save(&vault).unwrap();
    let processes = MockProcesses {
        running: RefCell::new(vec![independent_agy()]),
        ..Default::default()
    };
    for dry_run in [true, false] {
        assert!(matches!(
            fixture.switch(&processes, true, dry_run),
            Err(CoreError::InvalidConfig(_))
        ));
    }
    assert_eq!(fixture.cred.reads.get(), 0);
    assert_eq!(fixture.cred.writes.get(), 0);
    assert!(processes.terminated.borrow().is_empty());
    fixture.assert_restored();
}

#[test]
fn classifies_desktop_helpers_language_servers_and_independent_cli() {
    let mut helper = desktop();
    helper.pid = 11;
    helper.parent_pid = 10;
    helper.creation_time += 1;
    let processes = classify_processes(&[
        desktop(),
        helper,
        process(
            12,
            11,
            "LANGUAGE_SERVER.exe",
            &format!(
                "{}/resources/language_server.exe",
                INSTALL_DIR.to_uppercase().replace('\\', "/")
            ),
        ),
        unrelated_language_server(10),
        language_server(14, 1),
        process(
            15,
            10,
            "agy.exe",
            &format!(r"{INSTALL_DIR}\resources\agy.exe"),
        ),
        process(16, 1, "Antigravity.exe", ""),
        process(17, 1, "agy.exe", "agy.exe"),
        process(
            18,
            10,
            "language_server.exe",
            &format!(r"{INSTALL_DIR}-copy\language_server.exe"),
        ),
        process(
            19,
            10,
            "language_server.exe",
            &format!(r"{INSTALL_DIR}\..\language_server.exe"),
        ),
        independent_agy(),
        process(21, 1, "agy.exe", r"C:\other\ANTIGRAVITY.exe"),
        process(
            22,
            1,
            "Antigravity.exe",
            r"C:\Temp\unrelated\Antigravity.exe",
        ),
        language_server(23, 16),
    ]);
    assert_eq!(processes.desktop_main_pids, [10]);
    assert_eq!(processes.language_server_pids, [12]);
    assert_eq!(processes.cli_agy_pids, [20]);
}

fn windows_intent_request(
    f: &Fixture,
    force: bool,
    reload: bool,
) -> acct_protocol::AgySwitchIntentRequest {
    let vault = AgyStore::new(&f.paths).load().unwrap();
    let (account, target) = vault.resolve_switch_target(&f.target_id).unwrap();
    acct_protocol::AgySwitchIntentRequest {
        target_alias: target.alias(account).into(),
        credential_id: f.target_id.clone(),
        force_stop_external: force,
        reload_desktop_servers: reload,
        apply_saved: false,
    }
}

#[test]
fn windows_switch_intent_exact_authorized_generation_and_native_versions() {
    use crate::app::agy_switch_intent::Check;
    let f = Fixture::new();
    let processes = MockProcesses {
        running: RefCell::new(vec![desktop(), language_server(12, 10), independent_agy()]),
        respawn: Some((100, language_server(14, 10))),
        ..Default::default()
    };
    let store = AgyStore::new(&f.paths);
    let original = current_image(&store, &f.cred, StorageMode::Keyring).unwrap();
    let raw_vault = store.raw_version().unwrap();
    let no_force = windows_intent_request(&f, false, true);
    assert!(switch_intent_with(
        &f.paths,
        &mut Check::test_prepare(&no_force),
        &f.cred,
        &processes,
        StorageMode::Keyring,
        &|| ConfiguredFileMode::Disabled
    )
    .is_err());
    let no_reload = windows_intent_request(&f, true, false);
    assert!(switch_intent_with(
        &f.paths,
        &mut Check::test_prepare(&no_reload),
        &f.cred,
        &processes,
        StorageMode::Keyring,
        &|| ConfiguredFileMode::Disabled
    )
    .is_err());
    let request = windows_intent_request(&f, true, true);
    let mut preview = Check::test_prepare(&request);
    assert!(
        switch_intent_with(
            &f.paths,
            &mut preview,
            &f.cred,
            &processes,
            StorageMode::Keyring,
            &|| ConfiguredFileMode::Disabled
        )
        .unwrap()
        .dry_run
    );
    assert!(current_image(&store, &f.cred, StorageMode::Keyring).unwrap() == original);
    assert_eq!(store.raw_version().unwrap(), raw_vault);
    assert!(processes.terminated.borrow().is_empty());
    assert!(!has_pending_tx(&f.paths.data_dir).unwrap());
    assert!(
        !switch_intent_with(
            &f.paths,
            &mut preview.into_test_commit(),
            &f.cred,
            &processes,
            StorageMode::Keyring,
            &|| ConfiguredFileMode::Disabled
        )
        .unwrap()
        .dry_run
    );
    assert_eq!(*processes.terminated.borrow(), vec![20, 12]);
    assert!(store
        .load()
        .unwrap()
        .active
        .is_some_and(|active| active.credential_id == f.target_id));
    assert!(!has_pending_tx(&f.paths.data_dir).unwrap());
}

#[test]
fn committed_windows_intent_reports_unreviewed_writer_after_native_write_without_stopping_it() {
    use crate::app::agy_switch_intent::Check;
    let f = Fixture::new();
    let store = AgyStore::new(&f.paths);
    let target = credential_blob(
        &store
            .load()
            .unwrap()
            .slot(&f.target_id)
            .unwrap()
            .token_payload,
    )
    .unwrap();
    // The new external writer appears *only* while waiting for the old desktop
    // language server to reload, after the durable target image was written.
    let processes = MockProcesses {
        running: RefCell::new(vec![desktop(), language_server(12, 10)]),
        respawn: Some((100, independent_agy())),
        ..Default::default()
    };
    let request = windows_intent_request(&f, false, true);
    let config = || ConfiguredFileMode::Disabled;
    let mut preview = Check::test_prepare(&request);
    assert!(
        switch_intent_with(
            &f.paths,
            &mut preview,
            &f.cred,
            &processes,
            StorageMode::Keyring,
            &config
        )
        .unwrap()
        .dry_run
    );
    assert!(processes.terminated.borrow().is_empty());
    let result = switch_intent_with(
        &f.paths,
        &mut preview.into_test_commit(),
        &f.cred,
        &processes,
        StorageMode::Keyring,
        &config,
    )
    .unwrap();
    assert!(!result.dry_run);
    assert!(result
        .actions
        .iter()
        .any(|a| a.contains("Credentials were switched")
            && a.contains("process state changed")
            && a.contains("task recovery is not guaranteed")));
    assert_eq!(*processes.terminated.borrow(), [12]);
    assert!(processes
        .list_processes()
        .unwrap()
        .contains(&independent_agy()));
    f.assert_live_token(&target);
    assert!(store
        .load()
        .unwrap()
        .active
        .is_some_and(|active| active.credential_id == f.target_id));
    assert!(!has_pending_tx(&f.paths.data_dir).unwrap());
    let native = native_lease(&f.paths, SharedNativeScope::Windows, true).unwrap();
    assert!(!native.has_pending().unwrap());
}

#[test]
fn windows_switch_intent_rejects_changed_native_source_mode_vault_and_process_generation() {
    use crate::app::agy_switch_intent::Check;
    for drift in [
        "wcm",
        "cli",
        "desktop",
        "configuration",
        "vault",
        "pid-generation",
        "new-writer",
    ] {
        let f = Fixture::new();
        let store = AgyStore::new(&f.paths);
        let processes = MockProcesses {
            running: RefCell::new(vec![independent_agy()]),
            ..Default::default()
        };
        let request = windows_intent_request(&f, true, false);
        let mut preview = Check::test_prepare(&request);
        switch_intent_with(
            &f.paths,
            &mut preview,
            &f.cred,
            &processes,
            StorageMode::Keyring,
            &|| ConfiguredFileMode::Disabled,
        )
        .unwrap();
        let mut config = ConfiguredFileMode::Disabled;
        match drift {
            "wcm" => {
                let mut raw = f.old_cred.clone();
                raw.push(b' ');
                f.cred.blob.replace(Some(raw));
            }
            "cli" => {
                let mut raw = f.old_cli.clone();
                raw.push(b' ');
                atomic_write(&f.paths.gemini_dir().join(TOKEN_PATH), &raw).unwrap();
            }
            "desktop" => {
                let mut raw = f.old_jetski.clone();
                raw.push(b' ');
                atomic_write(&f.paths.gemini_dir().join(JETSKI_TOKEN_PATH), &raw).unwrap();
            }
            "configuration" => config = ConfiguredFileMode::Unset,
            "vault" => {
                let mut vault = store.load().unwrap();
                vault.accounts[0].updated_at += 1;
                store.save(&vault).unwrap();
            }
            "pid-generation" => processes.running.borrow_mut()[0].creation_time += 100,
            "new-writer" => {
                let mut extra = independent_agy();
                extra.pid = 21;
                extra.creation_time += 1;
                processes.running.borrow_mut().push(extra);
            }
            _ => unreachable!(),
        }
        let before = current_image(&store, &f.cred, StorageMode::Keyring).unwrap();
        let old_vault = store.raw_version().unwrap();
        assert!(
            switch_intent_with(
                &f.paths,
                &mut preview.into_test_commit(),
                &f.cred,
                &processes,
                StorageMode::Keyring,
                &|| config
            )
            .is_err(),
            "accepted {drift}"
        );
        assert!(current_image(&store, &f.cred, StorageMode::Keyring).unwrap() == before);
        assert_eq!(store.raw_version().unwrap(), old_vault);
        assert!(processes.terminated.borrow().is_empty());
        assert_eq!(f.cred.writes.get(), 0);
        assert!(!has_pending_tx(&f.paths.data_dir).unwrap());
    }
}

#[test]
fn reviewed_stop_rejects_reused_pid_or_parent_and_never_stops_replacement() {
    let originals = vec![desktop(), language_server(12, 10), independent_agy()];
    let external = stop_target(&originals, 20, WindowsStopRole::ExternalCli).unwrap();
    let server = stop_target(&originals, 12, WindowsStopRole::LanguageServer).unwrap();
    let processes = MockProcesses {
        running: RefCell::new(originals.clone()),
        ..Default::default()
    };
    processes.running.borrow_mut()[2].creation_time += 1;
    assert!(processes.terminate(&external).is_err());
    processes.running.borrow_mut()[0].creation_time += 100;
    assert!(processes.terminate(&server).is_err());
    let raw = processes.list_processes().unwrap();
    assert!(unknown_writer(&raw, &classify_processes(&raw)));
    assert!(processes.terminated.borrow().is_empty());
    processes.running.replace(originals);
    processes.terminate(&external).unwrap();
    processes.terminate(&server).unwrap();
    assert_eq!(*processes.terminated.borrow(), vec![20, 12]);
}

#[test]
fn reviewed_force_rejects_same_name_other_binary_and_replaced_image_generation() {
    use crate::app::agy_switch_intent::Check;
    let f = Fixture::new();
    let store = AgyStore::new(&f.paths);
    let mut unrelated = independent_agy();
    unrelated.image_path = r"C:\OtherTool\agy.exe".into();
    let processes = MockProcesses {
        running: RefCell::new(vec![unrelated]),
        ..Default::default()
    };
    let request = windows_intent_request(&f, true, false);
    let config = || ConfiguredFileMode::Disabled;
    let before = current_image(&store, &f.cred, StorageMode::Keyring).unwrap();
    let raw = store.raw_version().unwrap();
    assert!(switch_intent_with(
        &f.paths,
        &mut Check::test_prepare(&request),
        &f.cred,
        &processes,
        StorageMode::Keyring,
        &config
    )
    .is_err());
    assert!(processes.terminated.borrow().is_empty());
    processes.running.replace(vec![independent_agy()]);
    let mut preview = Check::test_prepare(&request);
    switch_intent_with(
        &f.paths,
        &mut preview,
        &f.cred,
        &processes,
        StorageMode::Keyring,
        &config,
    )
    .unwrap();
    // Physical image is replaced in place without changing process path/PID.
    processes.cli_image_generation.set(1);
    assert!(switch_intent_with(
        &f.paths,
        &mut preview.into_test_commit(),
        &f.cred,
        &processes,
        StorageMode::Keyring,
        &config
    )
    .is_err());
    assert!(processes.terminated.borrow().is_empty());
    assert!(current_image(&store, &f.cred, StorageMode::Keyring).unwrap() == before);
    assert_eq!(store.raw_version().unwrap(), raw);
    assert_eq!(f.cred.writes.get(), 0);
    assert!(!has_pending_tx(&f.paths.data_dir).unwrap());
    // Also recheck the private file proof at the actual termination seam.
    let original = vec![independent_agy()];
    let mut target = stop_target(&original, 20, WindowsStopRole::ExternalCli).unwrap();
    target.reviewed_cli = Some(processes.reviewed_cli_image(&original).unwrap());
    processes.cli_image_generation.set(2);
    assert!(processes.terminate(&target).is_err());
    assert!(processes.terminated.borrow().is_empty());
}

#[test]
fn reviewed_reload_never_accepts_unrelated_or_reused_parent() {
    let old = vec![desktop(), language_server(12, 10)];
    let plan = classify_processes(&old);
    let mut replacement = desktop();
    replacement.creation_time += 100;
    let processes = MockProcesses {
        running: RefCell::new(vec![replacement, language_server(14, 10)]),
        ..Default::default()
    };
    assert!(wait_reviewed_reload(&processes, &old, &plan, 100).is_err());
    processes
        .running
        .replace(vec![desktop(), language_server(14, 10)]);
    assert!(wait_reviewed_reload(&processes, &old, &plan, 100).unwrap());
    processes.running.replace(vec![
        desktop(),
        language_server(14, 10),
        language_server(15, 10),
    ]);
    assert!(wait_reviewed_reload(&processes, &old, &plan, 100).is_err());
    assert!(processes.terminated.borrow().is_empty());
}

#[test]
fn independent_cli_blocks_without_force_and_dry_run_leaves_everything_intact() {
    let fixture = Fixture::new();
    let processes = MockProcesses {
        running: RefCell::new(vec![desktop(), independent_agy()]),
        ..Default::default()
    };
    let error = fixture.switch(&processes, false, false).unwrap_err();
    assert_eq!(error.exit_code(), acct_protocol::ExitCode::PreflightBlocked);
    assert_eq!(error.error_info().details.unwrap()["pids"], json!([20]));
    let lock = fixture.paths.data_dir.join("operation.lock");
    {
        let _guard = AgyStore::new(&fixture.paths).lock().unwrap();
        assert!(matches!(
            fixture.switch(&processes, true, true),
            Err(CoreError::PreflightBlocked { .. })
        ));
    }
    fs::remove_file(&lock).unwrap();
    let planned = fixture.switch(&processes, true, true).unwrap();
    assert!(planned.dry_run && !planned.rollback_available);
    assert_eq!(planned.target_alias, "account");
    assert!(planned
        .actions
        .iter()
        .any(|action| action.contains("agy.exe")));
    assert_eq!(planned.sessions.len(), 1);
    assert_eq!(planned.sessions[0].pid, Some(20));
    assert_eq!(planned.sessions[0].provider, AccountProvider::Agy);
    assert!(!planned.sessions[0].interrupted);
    assert!(processes.terminated.borrow().is_empty());
    assert_eq!(fixture.cred.reads.get(), 1);
    assert!(!lock.exists());
    fixture.assert_restored();

    let switched = fixture.switch(&processes, true, false).unwrap();
    assert!(switched.sessions[0].interrupted);
    assert_eq!(*processes.terminated.borrow(), [20]);
    assert_eq!(
        classify_processes(&processes.list_processes().unwrap()).desktop_main_pids,
        [10]
    );
}

#[test]
fn dry_run_with_no_vault_leaves_data_dir_absent() {
    let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = Paths::from_dirs(dir.path().join("home"), dir.path().join("data"), None, None);
    assert!(matches!(
        switch_with(
            &paths,
            "missing",
            false,
            true,
            &MockCredStore::default(),
            &MockProcesses::default()
        ),
        Err(CoreError::InvalidArgs(_))
    ));
    assert!(!paths.data_dir.exists());
}

#[test]
fn archives_distinct_file_credentials_when_credential_manager_already_has_the_target() {
    let fixture = Fixture::new();
    fixture
        .cred
        .blob
        .replace(Some(credential_blob(&token(NEW)).unwrap()));
    // These previously unseen credentials share a subject with the target and outgoing slot.
    for (path, refresh) in [
        (JETSKI_TOKEN_PATH, "unarchived-jetski"),
        (TOKEN_PATH, "unarchived-cli"),
    ] {
        atomic_write(
            &fixture.paths.gemini_dir().join(path),
            &credential_blob(&token(refresh)).unwrap(),
        )
        .unwrap();
    }
    fixture
        .switch(&MockProcesses::default(), false, false)
        .unwrap();
    fixture.assert_live_token(&credential_blob(&token(NEW)).unwrap());
    let vault = AgyStore::new(&fixture.paths).load().unwrap();
    assert_eq!(vault.credentials.len(), 4);
    assert_eq!(
        vault
            .slot(&fixture.old_active.credential_id)
            .unwrap()
            .token_payload
            .token
            .refresh_token,
        OLD
    );
    assert_eq!(
        vault
            .slot(&fixture.target_id)
            .unwrap()
            .token_payload
            .token
            .refresh_token,
        NEW
    );
    for refresh in ["unarchived-jetski", "unarchived-cli"] {
        assert!(vault
            .credentials
            .iter()
            .any(|slot| slot.token_payload.token.refresh_token == refresh));
    }
}

#[test]
fn hot_switch_reapplies_all_stores_after_language_server_writeback() {
    let fixture = Fixture::new();
    let selected = credential_blob(&token(NEW)).unwrap();
    let on_exit = |pid| {
        assert_eq!(pid, 12);
        assert_eq!(
            read_tx_summary(&fixture.paths.data_dir).unwrap(),
            Some(("writing".into(), false))
        );
        fixture.assert_live_token(&selected);
        // Only the exact old bytes previously recorded per source may be
        // reapplied after the selected grant has already been written.
        fixture.cred.blob.replace(Some(fixture.old_cred.clone()));
        atomic_write(
            &fixture.paths.gemini_dir().join(TOKEN_PATH),
            &fixture.old_cli,
        )
        .unwrap();
        atomic_write(
            &fixture.paths.gemini_dir().join(JETSKI_TOKEN_PATH),
            &fixture.old_jetski,
        )
        .unwrap();
    };
    let processes = MockProcesses {
        running: RefCell::new(vec![desktop(), language_server(12, 10)]),
        on_exit: Some(&on_exit),
        respawn: Some((100, language_server(16, 10))),
        ..Default::default()
    };
    fixture.switch(&processes, false, false).unwrap();
    assert_eq!(*processes.terminated.borrow(), [12]);
    assert_eq!(processes.now.get(), 100);
    assert_eq!(fixture.cred.writes.get(), 2);
    assert!(fixture.cred.reads.get() > 4); // Each mutation rechecks all sources.
    fixture.assert_live_token(&selected);
    let vault = AgyStore::new(&fixture.paths).load().unwrap();
    assert_eq!(vault.credentials.len(), 2);
    assert_eq!(
        vault.active.as_ref().unwrap().credential_id,
        fixture.target_id
    );
    assert!(vault.slot(&fixture.target_id).unwrap().token_payload == token(NEW));
    assert!(
        vault
            .slot(&fixture.old_active.credential_id)
            .unwrap()
            .token_payload
            == token(OLD)
    );
    assert!(!has_pending_tx(&fixture.paths.data_dir).unwrap());
}

#[test]
fn initial_and_post_exit_read_back_mismatches_roll_back() {
    let fixture = Fixture::new();
    fixture.cred.wrong_after_write.set(1);
    let error = fixture
        .switch(&MockProcesses::default(), false, false)
        .unwrap_err();
    assert!(matches!(error, CoreError::CommandFailed(_)));
    assert!(error.to_string().contains("read-back"));
    assert_eq!(fixture.cred.writes.get(), 2);
    fixture.assert_restored();

    let fixture = Fixture::new();
    fixture.cred.wrong_after_write.set(1);
    let processes = MockProcesses {
        running: RefCell::new(vec![desktop(), language_server(12, 10)]),
        ..Default::default()
    };
    assert!(matches!(
        fixture.switch(&processes, false, false),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert_eq!(fixture.cred.writes.get(), 1); // No rollback while a writer may run.
    assert!(
        recover_with(&fixture.paths, &fixture.cred)
            .unwrap()
            .recovered
    );
    fixture.assert_restored();
}

#[test]
fn post_write_rotation_may_belong_to_target_and_is_never_adopted_or_overwritten() {
    for business in [false, true] {
        let target = if business {
            business_token(NEW)
        } else {
            token(NEW)
        };
        let fixture = Fixture::with_target(target.clone());
        let rotated = credential_blob(&if business {
            business_token(ROTATED)
        } else {
            token(ROTATED)
        })
        .unwrap();
        let on_exit = |_| fixture.writeback(&rotated);
        let processes = MockProcesses {
            running: RefCell::new(vec![desktop(), language_server(12, 10)]),
            on_exit: Some(&on_exit),
            ..Default::default()
        };
        assert!(matches!(
            fixture.switch(&processes, false, false),
            Err(CoreError::RecoveryRequired(_))
        ));
        assert_eq!(
            read_tx_summary(&fixture.paths.data_dir).unwrap(),
            Some(("writing".into(), true))
        );
        fixture.assert_live_token(&rotated);
        assert_eq!(fixture.cred.writes.get(), 1);
        assert!(matches!(
            recover_with(&fixture.paths, &fixture.cred),
            Err(CoreError::RecoveryRequired(_))
        ));
        fixture.assert_live_token(&rotated);
        assert_eq!(fixture.cred.writes.get(), 1);
        let store = AgyStore::new(&fixture.paths);
        let vault = store.load().unwrap();
        assert!(vault
            .slot(&fixture.old_active.credential_id)
            .is_some_and(|slot| slot.token_payload == token(OLD)));
        assert!(vault
            .slot(&fixture.target_id)
            .is_some_and(|slot| slot.token_payload == target));
        assert!(has_pending_tx(&fixture.paths.data_dir).unwrap());
    }
}

#[test]
fn exit_timeout_rolls_back_and_preserves_missing_originals() {
    let fixture = Fixture::new();
    fixture.cred.blob.replace(None);
    for path in [JETSKI_TOKEN_PATH, TOKEN_PATH] {
        remove_file(&fixture.paths.gemini_dir().join(path)).unwrap();
    }
    let processes = MockProcesses {
        running: RefCell::new(vec![desktop(), language_server(12, 10)]),
        keep_alive: true,
        ..Default::default()
    };
    let error = fixture.switch(&processes, false, false).unwrap_err();
    assert!(error
        .to_string()
        .contains("waiting for Antigravity language servers to exit"));
    assert_eq!(processes.now.get(), 5000);
    assert!(has_pending_tx(&fixture.paths.data_dir).unwrap());
    assert_eq!(fixture.cred.deletes.get(), 0); // Still-running writers block automatic undo.
    assert!(
        recover_with(&fixture.paths, &fixture.cred)
            .unwrap()
            .recovered
    );
    assert_eq!(fixture.cred.deletes.get(), 1);
    assert!(fixture.cred.blob.borrow().is_none());
    assert!(fixture.file(JETSKI_TOKEN_PATH).is_none());
    assert!(fixture.file(TOKEN_PATH).is_none());
    assert!(!has_pending_tx(&fixture.paths.data_dir).unwrap());
}

#[test]
fn respawn_timeout_keeps_successful_switch_and_reports_action() {
    let fixture = Fixture::new();
    let processes = MockProcesses {
        running: RefCell::new(vec![desktop(), language_server(12, 10)]),
        ..Default::default()
    };
    let result = fixture.switch(&processes, false, false).unwrap();
    assert!(result
        .actions
        .iter()
        .any(|action| action.contains("within 3 seconds")));
    assert_eq!(*processes.terminated.borrow(), [12]);
    assert_eq!(processes.now.get(), 3000);
    assert!(!has_pending_tx(&fixture.paths.data_dir).unwrap());
}

#[test]
fn service_status_reports_processes_and_refresh_token_sync() {
    let fixture = Fixture::new();
    let processes = MockProcesses {
        running: RefCell::new(vec![desktop(), language_server(12, 10), independent_agy()]),
        ..Default::default()
    };
    let status = || {
        service_with(
            &fixture.paths,
            ServiceAction::Status,
            None,
            &fixture.cred,
            &processes,
        )
        .unwrap()
    };
    let data = status();
    assert_eq!(data.service.name, "antigravity-desktop");
    assert!(data.service.running);
    assert!(data.logs.is_empty());
    let details = data.details.unwrap();
    assert_eq!(
        details["processes"],
        json!({"desktop_main_pids": [10], "language_server_pids": [12], "cli_agy_pids": [20]})
    );
    assert_eq!(details["credential_sync"]["in_sync"], true);
    assert!(!details.to_string().contains(OLD));

    processes.running.replace(vec![independent_agy()]);
    atomic_write(
        &fixture.paths.gemini_dir().join(JETSKI_TOKEN_PATH),
        &credential_blob(&token(NEW)).unwrap(),
    )
    .unwrap();
    let data = status();
    assert!(!data.service.running);
    let details = data.details.unwrap();
    let sync = &details["credential_sync"];
    assert_eq!(sync["in_sync"], false);
    assert_eq!(sync["jetski"]["matches_credential_manager"], false);
    assert_eq!(sync["cli_token"]["matches_credential_manager"], true);

    processes.running.replace(vec![language_server(12, 1)]);
    fixture.cred.blob.replace(None);
    atomic_write(
        &fixture.paths.gemini_dir().join(TOKEN_PATH),
        b"invalid JSON",
    )
    .unwrap();
    let data = status();
    assert!(!data.service.running);
    let details = data.details.unwrap();
    let sync = &details["credential_sync"];
    assert_eq!(sync["in_sync"], false);
    assert_eq!(sync["credential_manager"], "missing");
    assert_eq!(sync["cli_token"]["state"], "invalid");

    for path in [JETSKI_TOKEN_PATH, TOKEN_PATH] {
        remove_file(&fixture.paths.gemini_dir().join(path)).unwrap();
    }
    let details = status().details.unwrap();
    assert_eq!(details["credential_sync"]["jetski"]["state"], "missing");
    assert_eq!(details["credential_sync"]["cli_token"]["state"], "missing");
}

#[test]
fn service_actions_on_windows_explain_available_commands() {
    let fixture = Fixture::new();
    for action in [
        ServiceAction::Start,
        ServiceAction::Stop,
        ServiceAction::Restart,
        ServiceAction::Logs,
        ServiceAction::Upgrade,
    ] {
        let error = service_with(
            &fixture.paths,
            action,
            Some(10),
            &fixture.cred,
            &MockProcesses::default(),
        )
        .unwrap_err();
        assert!(matches!(error, CoreError::InvalidArgs(_)));
        assert!(error.to_string().contains("acct service agy status"));
        let guidance = if action == ServiceAction::Upgrade {
            "agy update"
        } else {
            "antigravity-cli-daemon systemd"
        };
        assert!(error.to_string().contains(guidance));
    }
    let error = service_with(
        &fixture.paths,
        ServiceAction::EnableLinger,
        None,
        &fixture.cred,
        &MockProcesses::default(),
    )
    .unwrap_err();
    assert!(matches!(
        error,
        CoreError::NotImplemented(message) if message == "Linger is only supported on Linux and WSL"
    ));
    assert_eq!(fixture.cred.reads.get(), 0);
}

const BUSINESS_PROJECT: &str = "gcp-project-1";
const APP_STORAGE: &str = r#"{"agy.onboarding.lastLoginUsername":"old@example.test","agy.onboarding.lastLoginIsGcpTos":"false","telemetry":{"enabled":true},"lastWorkspace":"/tmp/work"}"#;

fn business_token(refresh: &str) -> AgyOAuthTokenFile {
    parse_cli_token(
        &serde_json::to_vec(&json!({
            "auth_method": "business",
            "id_token_email": "test@example.test",
            "id_token": "header.eyJzdWIiOiIxMjMifQ.signature",
            "project_id": BUSINESS_PROJECT,
            "location": "us-central1",
            "user_tier": "standard",
            "writer_id": "writer-1",
            "license_type": "enterprise",
            "future_flag": true,
            "token": { "refresh_token": refresh, "access_token": "access" },
        }))
        .unwrap(),
    )
    .unwrap()
}

impl Fixture {
    /// Point the fixture at a private `app_storage.json` and return its path.
    fn with_app_storage(&mut self, contents: &[u8]) -> std::path::PathBuf {
        let path = self._dir.path().join("Antigravity/app_storage.json");
        atomic_write(&path, contents).unwrap();
        self.paths = self.paths.clone().with_agy_app_storage(Some(path.clone()));
        path
    }
}

fn app_storage_state(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn app_storage_fixture() -> serde_json::Value {
    serde_json::from_str(APP_STORAGE).unwrap()
}

#[test]
fn credential_blob_round_trips_business_metadata_within_the_limit() {
    let business = business_token(NEW);
    let blob = credential_blob(&business).unwrap();
    assert!(blob.len() <= MAX_CRED_BLOB_BYTES);
    assert_eq!(parse_cli_token(&blob).unwrap(), business);
}

#[test]
fn switch_sets_app_storage_onboarding_state_for_both_auth_methods() {
    for (business, expected_tos) in [(false, "false"), (true, "true")] {
        let mut fixture = Fixture::with_target(if business {
            business_token(NEW)
        } else {
            token(NEW)
        });
        let path = fixture.with_app_storage(APP_STORAGE.as_bytes());
        fixture
            .switch(&MockProcesses::default(), false, false)
            .unwrap();
        let state = app_storage_state(&path);
        assert_eq!(
            state["agy.onboarding.lastLoginUsername"],
            "test@example.test"
        );
        assert_eq!(state["agy.onboarding.lastLoginIsGcpTos"], expected_tos);
        assert_eq!(state["telemetry"], json!({"enabled": true}));
        assert_eq!(state["lastWorkspace"], "/tmp/work");
        // The switched credential keeps its business metadata in every store.
        let live = parse_cli_token(&fixture.cred.blob.borrow().clone().unwrap()).unwrap();
        assert_eq!(live.is_business(), business);
        assert_eq!(
            live.project_id.as_deref(),
            business.then_some(BUSINESS_PROJECT)
        );
    }
}

#[test]
fn same_subject_independent_gcp_enterprise_and_consumer_round_trip_keeps_each_grant() {
    // Entirely synthetic. The enterprise license marker is not a PAYG fixture.
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let app_storage = root.path().join("Antigravity/app_storage.json");
    atomic_write(&app_storage, APP_STORAGE.as_bytes()).unwrap();
    let paths = Paths::from_dirs(
        root.path().join("home"),
        root.path().join("data"),
        None,
        None,
    )
    .with_agy_app_storage(Some(app_storage.clone()));
    let make =
        |method, refresh, project: Option<&str>, location: Option<&str>, license: Option<&str>| {
            let mut raw = json!({
                "auth_method": method,
                "id_token_email": "test@example.test",
                "id_token": "header.eyJzdWIiOiIxMjMifQ.signature",
                "token": { "refresh_token": refresh, "access_token": "fixture-access" }
            });
            for (key, value) in [
                ("project_id", project),
                ("location", location),
                ("license_type", license),
            ] {
                if let Some(value) = value {
                    raw[key] = json!(value);
                }
            }
            parse_cli_token(&encode_json(&raw).unwrap()).unwrap()
        };
    let consumer = make("consumer", "fixture-consumer-grant", None, None, None);
    let project = make(
        "gcp",
        "fixture-enterprise-grant",
        Some(BUSINESS_PROJECT),
        Some("global"),
        Some("enterprise"),
    );
    let initial = credential_blob(&consumer).unwrap();
    for (alias, expected) in [("personal", &consumer), ("enterprise-project", &project)] {
        let input = root.path().join(format!("{alias}.json"));
        atomic_write(&input, &credential_blob(expected).unwrap()).unwrap();
        slots::import(&paths, &input, Some(alias)).unwrap();
    }
    let store = AgyStore::new(&paths);
    let (personal_id, project_id, sub) = {
        let _lock = store.lock_clear().unwrap();
        let mut vault = store.load().unwrap();
        let (_, personal) = vault.resolve_switch_target("personal").unwrap();
        let (_, target) = vault.resolve_switch_target("enterprise-project").unwrap();
        let ids = (
            personal.credential_id.clone(),
            target.credential_id.clone(),
            personal.account_sub.clone(),
        );
        assert_eq!(target.account_sub, ids.2);
        assert_ne!(ids.0, ids.1);
        assert_ne!(personal.refresh_hash, target.refresh_hash);
        vault.active = Some(ActiveAgyRecord::new(personal, &consumer, &initial));
        store.save(&vault).unwrap();
        ids
    };
    for filename in [TOKEN_PATH, JETSKI_TOKEN_PATH] {
        atomic_write(&paths.gemini_dir().join(filename), &initial).unwrap();
    }
    let cred = MockCredStore {
        blob: RefCell::new(Some(initial)),
        ..Default::default()
    };
    let processes = MockProcesses::default();

    for (alias, id, expected, tos) in [
        ("enterprise-project", &project_id, &project, "true"),
        ("personal", &personal_id, &consumer, "false"),
        ("enterprise-project", &project_id, &project, "true"),
    ] {
        let result = switch_with(&paths, alias, false, false, &cred, &processes).unwrap();
        assert_eq!(result.target_alias, alias);
        assert!(!result.dry_run);
        assert!(!has_pending_tx(&paths.data_dir).unwrap());
        let expected_bytes = credential_blob(expected).unwrap();
        for filename in [TOKEN_PATH, JETSKI_TOKEN_PATH] {
            let actual = fs::read(paths.gemini_dir().join(filename)).unwrap();
            assert_eq!(actual, expected_bytes);
            assert_eq!(parse_cli_token(&actual).unwrap(), *expected);
        }
        assert_eq!(
            cred.blob.borrow().as_deref(),
            Some(expected_bytes.as_slice())
        );
        let live = read_active_with(&paths, &cred, StorageMode::Keyring)
            .unwrap()
            .unwrap();
        let actual = parse_cli_token(&live).unwrap();
        assert_eq!(actual, *expected);
        assert_eq!(actual.auth_method_str(), expected.auth_method_str());
        assert_eq!(actual.project_id, expected.project_id);
        assert_eq!(actual.effective_location(), expected.effective_location());
        assert_eq!(actual.license_type, expected.license_type);
        let vault = store.load().unwrap();
        assert_eq!(vault.accounts.len(), 1);
        assert_eq!(vault.accounts[0].sub, sub);
        assert_eq!(vault.accounts[0].email, "test@example.test");
        assert_eq!(vault.credentials.len(), 2);
        assert!(vault.pending_refresh.is_empty());
        assert_eq!(vault.slot(&personal_id).unwrap().token_payload, consumer);
        assert_eq!(vault.slot(&project_id).unwrap().token_payload, project);
        let (account, selected) = vault.resolve_switch_target(alias).unwrap();
        assert_eq!(&selected.credential_id, id);
        assert_eq!(account.sub, sub);
        let active = vault.active.as_ref().unwrap();
        assert_eq!(&active.credential_id, id);
        assert_eq!(active.sub, sub);
        assert_eq!(active.refresh_hash, selected.refresh_hash);
        assert_eq!(
            &vault.active_slot(&live, &actual).unwrap().credential_id,
            id
        );
        let storage = app_storage_state(&app_storage);
        assert_eq!(
            storage["agy.onboarding.lastLoginUsername"],
            "test@example.test"
        );
        assert_eq!(storage["agy.onboarding.lastLoginIsGcpTos"], tos);
        assert_eq!(storage["telemetry"], json!({"enabled": true}));
        assert_eq!(storage["lastWorkspace"], "/tmp/work");
    }
    assert!(processes.terminated.borrow().is_empty());
}

#[test]
fn failed_switch_restores_the_app_storage_onboarding_keys() {
    let mut fixture = Fixture::with_target(business_token(NEW));
    let path = fixture.with_app_storage(APP_STORAGE.as_bytes());
    let processes = MockProcesses {
        running: RefCell::new(vec![desktop(), language_server(12, 10)]),
        keep_alive: true,
        ..Default::default()
    };
    let error = fixture.switch(&processes, false, false).unwrap_err();
    assert!(error
        .to_string()
        .contains("waiting for Antigravity language servers to exit"));
    assert!(has_pending_tx(&fixture.paths.data_dir).unwrap());
    assert!(
        recover_with(&fixture.paths, &fixture.cred)
            .unwrap()
            .recovered
    );
    assert_eq!(app_storage_state(&path), app_storage_fixture());
    fixture.assert_restored();
}

#[test]
fn recovery_journals_only_the_owned_onboarding_keys() {
    let mut fixture = Fixture::with_target(business_token(NEW));
    let path = fixture.with_app_storage(APP_STORAGE.as_bytes());
    let processes = MockProcesses {
        running: RefCell::new(vec![desktop(), language_server(12, 10)]),
        keep_alive: true,
        ..Default::default()
    };
    let error = fixture.switch(&processes, false, false).unwrap_err();
    assert!(matches!(error, CoreError::RecoveryRequired(_)));
    let record = read_tx(&fixture.paths.data_dir).unwrap().unwrap();
    let payload: WindowsSwitchJournal = record
        .payload_as(&AgyStore::new(&fixture.paths).crypto)
        .unwrap();
    assert_eq!(
        payload.original.app,
        Some([
            SavedAppStorageValue::Present(json!("old@example.test")),
            SavedAppStorageValue::Present(json!("false"))
        ])
    );
    // Recovery only undoes writes the switch itself left behind.
    assert_eq!(
        payload.target.app,
        Some([
            SavedAppStorageValue::Present(json!("test@example.test")),
            SavedAppStorageValue::Present(json!("true"))
        ])
    );
    let recovered = recover_with(&fixture.paths, &fixture.cred).unwrap();
    assert!(recovered.recovered);
    assert_eq!(app_storage_state(&path), app_storage_fixture());
}

#[test]
fn recovery_keeps_unrelated_settings_changed_while_the_switch_is_pending() {
    let mut fixture = Fixture::with_target(business_token(NEW));
    let path = fixture.with_app_storage(APP_STORAGE.as_bytes());
    let processes = MockProcesses {
        running: RefCell::new(vec![desktop(), language_server(12, 10)]),
        keep_alive: true,
        ..Default::default()
    };
    assert!(matches!(
        fixture.switch(&processes, false, false),
        Err(CoreError::RecoveryRequired(_))
    ));
    let mut state: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    state.insert("lastWorkspace".into(), json!("/tmp/other"));
    state.insert("theme".into(), json!("light"));
    atomic_write(&path, &encode_json(&state).unwrap()).unwrap();
    assert!(
        recover_with(&fixture.paths, &fixture.cred)
            .unwrap()
            .recovered
    );
    let state = app_storage_state(&path);
    assert_eq!(
        state["agy.onboarding.lastLoginUsername"],
        "old@example.test"
    );
    assert_eq!(state["agy.onboarding.lastLoginIsGcpTos"], "false");
    assert_eq!(state["lastWorkspace"], "/tmp/other");
    assert_eq!(state["theme"], "light");
    assert_eq!(state["telemetry"], json!({"enabled": true}));
}

#[test]
fn rollback_restores_absent_onboarding_keys_as_absent() {
    let mut fixture = Fixture::with_target(business_token(NEW));
    let path = fixture.with_app_storage(br#"{"telemetry":{"enabled":true}}"#);
    let processes = MockProcesses {
        running: RefCell::new(vec![desktop(), language_server(12, 10)]),
        keep_alive: true,
        ..Default::default()
    };
    assert!(fixture.switch(&processes, false, false).is_err());
    assert!(
        recover_with(&fixture.paths, &fixture.cred)
            .unwrap()
            .recovered
    );
    // Both keys were written by the switch and removed again by the rollback.
    assert_eq!(
        app_storage_state(&path),
        json!({"telemetry": {"enabled": true}})
    );
}

#[test]
fn switch_refuses_corrupt_app_storage_before_changing_credentials() {
    let mut fixture = Fixture::new();
    let path = fixture.with_app_storage(b"not json");
    let processes = MockProcesses::default();
    let error = fixture.switch(&processes, false, false).unwrap_err();
    assert!(matches!(error, CoreError::InvalidConfig(_)), "{error}");
    assert_eq!(fs::read(&path).unwrap(), b"not json");
    assert_eq!(fixture.cred.writes.get(), 0);
    assert!(processes.terminated.borrow().is_empty());
    fixture.assert_restored();
}

#[cfg(unix)]
#[test]
fn switch_rejects_a_linked_app_storage_file() {
    let mut fixture = Fixture::new();
    let target = fixture._dir.path().join("linked-app-storage.json");
    atomic_write(&target, APP_STORAGE.as_bytes()).unwrap();
    let path = fixture._dir.path().join("Antigravity/app_storage.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&target, &path).unwrap();
    fixture.paths = fixture.paths.clone().with_agy_app_storage(Some(path));
    let error = fixture
        .switch(&MockProcesses::default(), false, false)
        .unwrap_err();
    assert!(error.to_string().contains("Symbolic links"), "{error}");
    assert_eq!(fs::read(&target).unwrap(), APP_STORAGE.as_bytes());
    assert_eq!(fixture.cred.writes.get(), 0);
}

#[test]
fn mobile_confirmation_rechecks_the_active_credential_under_the_switch_lock() {
    let f = Fixture::new();
    let vault = AgyStore::new(&f.paths).load().unwrap();
    let selected = vault.slot(&f.target_id).unwrap();
    let before = read_active_with(&f.paths, &f.cred, StorageMode::Keyring).unwrap();
    let expected = crate::agy::Confirmation::new(selected, before.as_deref());
    let control = MockProcesses::default();
    let run = |dry_run| {
        switch_with_options(
            &f.paths,
            &f.target_id,
            SwitchOptions {
                dry_run,
                force_stop_external: false,
                expected: Some(&expected),
            },
            &f.cred,
            &control,
            StorageMode::Keyring,
        )
    };
    assert!(run(true).unwrap().dry_run);
    let late = credential_blob(&token("another-login")).unwrap();
    f.writeback(&late);
    let error = run(false).unwrap_err();
    assert!(error.to_string().contains("credentials changed"));
    f.assert_live_token(&late);
    assert!(control.terminated.borrow().is_empty());
    assert!(!crate::agy::has_pending_tx(&f.paths.data_dir).unwrap());
}

#[test]
fn file_only_reads_valid_files_without_touching_unavailable_keyring() {
    let f = Fixture::new();
    f.cred.session_unavailable.set(true);
    assert!(read_active_with(&f.paths, &f.cred, StorageMode::FileOnly)
        .unwrap()
        .is_some());
    assert_eq!(f.cred.reads.get(), 0);
    assert!(matches!(
        read_active_with(&f.paths, &f.cred, StorageMode::Keyring),
        Err(CoreError::AgyCredentialSessionUnavailable)
    ));
    f.cred.forbid_wcm.set(true);
    let details = service_with_mode(
        &f.paths,
        ServiceAction::Status,
        None,
        &f.cred,
        &MockProcesses::default(),
        StorageMode::FileOnly,
        ConfiguredFileMode::Enabled,
    )
    .unwrap()
    .details
    .unwrap();
    let sync = &details["credential_sync"];
    assert_eq!(sync["active_state"], "valid");
    assert_eq!(sync["credential_manager"], "not_checked");
    assert_eq!(sync["files_in_sync"], true);
    assert_eq!(sync["in_sync"], true);
    assert!(sync["residual_keyring"].is_null());
    assert_eq!(sync["matches_user_mode"], true);
    assert_eq!(sync["running_desktop_mode"], "unknown");
    let dry = switch_with_options(
        &f.paths,
        &f.target_id,
        SwitchOptions {
            force_stop_external: false,
            dry_run: true,
            expected: None,
        },
        &f.cred,
        &MockProcesses::default(),
        StorageMode::FileOnly,
    )
    .unwrap();
    assert!(dry.dry_run);
    assert_eq!(f.cred.reads.get(), 1);
    assert_eq!(f.cred.writes.get(), 0);
    assert_eq!(f.cred.deletes.get(), 0);
}

#[test]
fn file_only_switch_does_not_apply_keyring_capacity_limit_or_recreate_entry() {
    let f = Fixture::new();
    f.cred.forbid_wcm.set(true);
    let store = AgyStore::new(&f.paths);
    let mut vault = store.load().unwrap();
    vault
        .update_token(&f.target_id, token_with_size(MAX_CRED_BLOB_BYTES + 1))
        .unwrap();
    store.save(&vault).unwrap();
    let options = || SwitchOptions {
        force_stop_external: false,
        dry_run: false,
        expected: None,
    };
    let running = MockProcesses {
        running: RefCell::new(vec![desktop(), language_server(12, 10)]),
        ..Default::default()
    };
    assert!(matches!(
        switch_with_options(
            &f.paths,
            &f.target_id,
            options(),
            &f.cred,
            &running,
            StorageMode::FileOnly
        ),
        Err(CoreError::PreflightBlocked { .. })
    ));
    assert!(running.terminated.borrow().is_empty());
    assert_eq!(f.cred.deletes.get(), 0);
    switch_with_options(
        &f.paths,
        &f.target_id,
        options(),
        &f.cred,
        &MockProcesses::default(),
        StorageMode::FileOnly,
    )
    .unwrap();
    assert_eq!(f.cred.writes.get(), 0);
    assert_eq!(f.cred.deletes.get(), 0);
    assert_eq!(f.cred.reads.get(), 0);
    assert_eq!(f.cred.blob.borrow().as_deref(), Some(f.old_cred.as_slice()));
    let cli = f.file(TOKEN_PATH).unwrap();
    assert!(cli.len() > MAX_CRED_BLOB_BYTES);
    assert_eq!(f.file(JETSKI_TOKEN_PATH).as_deref(), Some(cli.as_slice()));
    assert!(!has_pending_tx(&f.paths.data_dir).unwrap());
}

#[test]
fn mismatching_unified_sources_are_not_reported_as_an_active_login() {
    let f = Fixture::new();
    atomic_write(
        &f.paths.gemini_dir().join(TOKEN_PATH),
        &credential_blob(&token(NEW)).unwrap(),
    )
    .unwrap();
    for mode in [StorageMode::Keyring, StorageMode::FileOnly] {
        assert!(matches!(
            read_active_with(&f.paths, &f.cred, mode),
            Err(CoreError::PreflightBlocked { .. })
        ));
    }
    let detail = service_with_mode(
        &f.paths,
        ServiceAction::Status,
        None,
        &f.cred,
        &MockProcesses::default(),
        StorageMode::FileOnly,
        ConfiguredFileMode::Disabled,
    )
    .unwrap()
    .details
    .unwrap();
    assert_eq!(detail["credential_sync"]["active_state"], "conflict");
    assert!(detail["credential_sync"]["residual_keyring"].is_null());
    assert_eq!(detail["credential_sync"]["matches_user_mode"], false);
}

#[test]
fn recovery_rejects_legacy_or_other_mode_journal_before_touching_storage() {
    let f = Fixture::new();
    let path = f.paths.data_dir.join(crate::agy::TX_FILE);
    for platform in ["windows", "windows-unified-file"] {
        let fixture = json!({
            "version": 1, "platform": platform, "phase": "writing",
            "recovery_required": true, "payload_b64": "synthetic-invalid-payload",
        });
        let bytes = serde_json::to_vec(&fixture).unwrap();
        atomic_write(&path, &bytes).unwrap();
        assert!(matches!(
            recover_with(&f.paths, &f.cred),
            Err(CoreError::RecoveryRequired(_))
        ));
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(f.cred.reads.get(), 0);
        assert_eq!(f.cred.writes.get(), 0);
        assert_eq!(f.cred.deletes.get(), 0);
    }
}

#[test]
fn guarded_recovery_preflights_all_sources_and_preserves_unknown_drift() {
    for index in 0..5 {
        let mut f = Fixture::new();
        let app = f.with_app_storage(APP_STORAGE.as_bytes());
        let store = AgyStore::new(&f.paths);
        let journal = f.journal(StorageMode::Keyring, AgyTxPhase::Writing);
        journal.persist(&store).unwrap();
        journal
            .transition(&store, &f.cred, &journal.target, || Ok(()))
            .unwrap();
        let foreign = credential_blob(&token("third-party-grant")).unwrap();
        match index {
            0 => {
                f.cred.blob.replace(Some(foreign));
            }
            1 | 2 => atomic_write(&native_path(&f.paths, index).unwrap(), &foreign).unwrap(),
            3 => {
                let mut vault = store.load().unwrap();
                let mut active = vault.active.clone().unwrap();
                active.token_sha256 = "external-active-record".into();
                vault.active = Some(active);
                store.save(&vault).unwrap();
            }
            4 => {
                let mut state: serde_json::Map<String, serde_json::Value> =
                    serde_json::from_slice(&fs::read(&app).unwrap()).unwrap();
                state.insert(
                    super::super::APP_STORAGE_USERNAME.into(),
                    json!("third@example.test"),
                );
                atomic_write(&app, &encode_json(&state).unwrap()).unwrap();
            }
            _ => unreachable!(),
        }
        let before = current_image(&store, &f.cred, StorageMode::Keyring).unwrap();
        let writes = f.cred.writes.get();
        let deletes = f.cred.deletes.get();
        assert!(matches!(
            recover_with(&f.paths, &f.cred),
            Err(CoreError::RecoveryRequired(_))
        ));
        assert!(current_image(&store, &f.cred, StorageMode::Keyring).unwrap() == before);
        assert_eq!(f.cred.writes.get(), writes);
        assert_eq!(f.cred.deletes.get(), deletes);
        assert!(has_pending_tx(&f.paths.data_dir).unwrap());
    }
}

#[test]
fn originally_absent_sources_are_not_deleted_if_an_external_grant_appears() {
    for index in 0..3 {
        let f = Fixture::new();
        if index == 0 {
            f.cred.blob.replace(None);
        } else {
            remove_file(&native_path(&f.paths, index).unwrap()).unwrap();
        }
        let store = AgyStore::new(&f.paths);
        let journal = f.journal(StorageMode::Keyring, AgyTxPhase::Writing);
        assert!(journal.original.native[index].is_none());
        journal.persist(&store).unwrap();
        let foreign = credential_blob(&token("new-unrelated-grant")).unwrap();
        if index == 0 {
            f.cred.blob.replace(Some(foreign));
        } else {
            atomic_write(&native_path(&f.paths, index).unwrap(), &foreign).unwrap();
        }
        let before = current_image(&store, &f.cred, StorageMode::Keyring).unwrap();
        assert!(matches!(
            recover_with(&f.paths, &f.cred),
            Err(CoreError::RecoveryRequired(_))
        ));
        assert!(current_image(&store, &f.cred, StorageMode::Keyring).unwrap() == before);
        assert_eq!(f.cred.deletes.get(), 0);
        assert!(has_pending_tx(&f.paths.data_dir).unwrap());
    }
}

#[test]
fn recovery_rechecks_between_steps_and_retains_journal_on_partial_failure() {
    let f = Fixture::new();
    let store = AgyStore::new(&f.paths);
    let journal = f.journal(StorageMode::Keyring, AgyTxPhase::Writing);
    journal.persist(&store).unwrap();
    journal
        .transition(&store, &f.cred, &journal.target, || Ok(()))
        .unwrap();
    let foreign = credential_blob(&token("third-party-after-first-step")).unwrap();
    f.cred.drift_after_write.set(f.cred.writes.get() + 1);
    f.cred.drift_file.replace(Some((
        f.paths.gemini_dir().join(TOKEN_PATH),
        foreign.clone(),
    )));
    let desktop = f.file(JETSKI_TOKEN_PATH);
    assert!(matches!(
        recover_with(&f.paths, &f.cred),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert_eq!(f.file(TOKEN_PATH).as_deref(), Some(foreign.as_slice()));
    assert_eq!(f.file(JETSKI_TOKEN_PATH), desktop);
    assert_eq!(f.cred.blob.borrow().as_deref(), Some(f.old_cred.as_slice()));
    assert!(has_pending_tx(&f.paths.data_dir).unwrap());
}

#[test]
fn committed_guarded_journal_is_cleanup_only_never_restore() {
    for drifted in [false, true] {
        let f = Fixture::new();
        let store = AgyStore::new(&f.paths);
        let mut journal = f.journal(StorageMode::Keyring, AgyTxPhase::Writing);
        journal.persist(&store).unwrap();
        journal
            .transition(&store, &f.cred, &journal.target, || Ok(()))
            .unwrap();
        journal.phase = AgyTxPhase::Starting;
        journal.persist(&store).unwrap();
        if drifted {
            atomic_write(&f.paths.gemini_dir().join(TOKEN_PATH), &f.old_cli).unwrap();
        }
        let before = current_image(&store, &f.cred, StorageMode::Keyring).unwrap();
        let writes = f.cred.writes.get();
        let deletes = f.cred.deletes.get();
        let result = recover_with(&f.paths, &f.cred);
        if drifted {
            assert!(matches!(result, Err(CoreError::RecoveryRequired(_))));
        } else {
            assert!(result.unwrap().message.contains("already committed"));
        }
        assert_eq!(has_pending_tx(&f.paths.data_dir).unwrap(), drifted);
        assert!(current_image(&store, &f.cred, StorageMode::Keyring).unwrap() == before);
        assert_eq!(f.cred.writes.get(), writes);
        assert_eq!(f.cred.deletes.get(), deletes);
    }
}

#[test]
fn legacy_authenticated_journal_remains_readable_but_never_replays() {
    let f = Fixture::new();
    let store = AgyStore::new(&f.paths);
    let payload = super::super::AgyTransactionPayload {
        was_running: false,
        target_credential_id: f.target_id.clone(),
        old_file_existed: true,
        original_token_b64: Some(STANDARD.encode(&f.old_cli)),
        original_jetski_b64: Some(STANDARD.encode(&f.old_jetski)),
        original_cred_b64: Some(STANDARD.encode(&f.old_cred)),
        original_app_storage_b64: None,
        app_storage_existed: false,
        app_storage_prev_username: None,
        app_storage_prev_gcp_tos: None,
        app_storage_written_username: None,
        app_storage_written_gcp_tos: None,
        settings_route: None,
        previous_active: Some(f.old_active.clone()),
        interrupted_pids: vec![],
    };
    super::super::save_tx(
        &f.paths.data_dir,
        &store.crypto,
        "windows-unified-keyring",
        AgyTxPhase::Writing,
        &payload,
    )
    .unwrap();
    let record = read_tx(&f.paths.data_dir).unwrap().unwrap();
    assert!(record.payload(&store.crypto).is_ok());
    let before = current_image(&store, &f.cred, StorageMode::Keyring).unwrap();
    assert!(matches!(
        recover_with(&f.paths, &f.cred),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert!(current_image(&store, &f.cred, StorageMode::Keyring).unwrap() == before);
    assert!(has_pending_tx(&f.paths.data_dir).unwrap());
    assert_eq!(f.cred.writes.get(), 0);
    let guard = native_lease(&f.paths, SharedNativeScope::Windows, true).unwrap();
    assert!(!guard.has_pending().unwrap());
}

#[test]
fn reviewed_windows_recovery_clears_only_the_reviewed_fence_generation() {
    struct NoProviderControl;
    impl WindowsProcessControl for NoProviderControl {
        fn list_processes(&self) -> Result<Vec<WindowsProcessInfo>, CoreError> {
            panic!("fence-only recovery must not inspect native processes");
        }
        fn terminate(&self, _: &WindowsStopTarget) -> Result<(), CoreError> {
            panic!("fence-only recovery must not terminate a native process");
        }
        fn sleep(&self, _: Duration) {
            panic!("fence-only recovery must not poll");
        }
        fn now_millis(&self) -> u64 {
            panic!("fence-only recovery must not poll");
        }
    }
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = Paths::from_dirs(
        root.path().join("home"),
        root.path().join("data"),
        None,
        None,
    );
    let cli = paths.gemini_dir().join(TOKEN_PATH);
    let desktop = paths.gemini_dir().join(JETSKI_TOKEN_PATH);
    atomic_write(&cli, b"fixture-cli-unparsed").unwrap();
    atomic_write(&desktop, b"fixture-desktop-unparsed").unwrap();
    let cred = MockCredStore {
        blob: RefCell::new(Some(b"fixture-keyring-unparsed".to_vec())),
        ..Default::default()
    };
    let store = AgyStore::new(&paths);
    let prepare = || {
        let _operation = store.lock().unwrap();
        let native = native_lease(&paths, SharedNativeScope::Windows, true).unwrap();
        native.mark_pending().unwrap();
        crate::app::recovery_inspect::review_binding_for_native(
            &paths.data_dir,
            AccountProvider::Agy,
            &native,
        )
        .unwrap()
    };
    let recover = |binding: &str| {
        recover_with_mode_impl(
            &paths,
            &cred,
            StorageMode::Keyring,
            || panic!("fence-only recovery must not consult native configuration"),
            &NoProviderControl,
            Some(binding),
        )
    };
    let first = prepare();
    let initial = recover(&first).unwrap();
    assert!(!initial.recovered && initial.status == "clean");
    assert!(initial.message.contains("coordination record"));
    assert!(native_lease(&paths, SharedNativeScope::Windows, true)
        .unwrap()
        .require_clear()
        .is_ok());

    let second = prepare();
    assert_ne!(first, second);
    assert!(recover(&first).is_err());
    assert!(native_lease(&paths, SharedNativeScope::Windows, true)
        .unwrap()
        .has_pending()
        .unwrap());
    assert_eq!(cred.reads.get(), 0);
    assert_eq!(cred.writes.get(), 0);
    assert_eq!(cred.deletes.get(), 0);
    assert_eq!(fs::read(&cli).unwrap(), b"fixture-cli-unparsed");
    assert_eq!(fs::read(&desktop).unwrap(), b"fixture-desktop-unparsed");
    assert!(!recover(&second).unwrap().recovered);
    assert!(native_lease(&paths, SharedNativeScope::Windows, true)
        .unwrap()
        .require_clear()
        .is_ok());
    assert_eq!(cred.reads.get(), 0);
    assert_eq!(cred.writes.get(), 0);
    assert_eq!(cred.deletes.get(), 0);
    assert_eq!(
        cred.blob.borrow().as_deref(),
        Some(b"fixture-keyring-unparsed".as_slice())
    );
    assert_eq!(fs::read(&cli).unwrap(), b"fixture-cli-unparsed");
    assert_eq!(fs::read(&desktop).unwrap(), b"fixture-desktop-unparsed");
    assert!(!has_pending_tx(&paths.data_dir).unwrap());
}

#[test]
fn unfenced_guarded_recovery_adopts_only_the_proven_original_scope() {
    let f = Fixture::new();
    let store = AgyStore::new(&f.paths);
    let journal = f.journal(StorageMode::Keyring, AgyTxPhase::Writing);
    journal.persist(&store).unwrap();
    journal
        .transition(&store, &f.cred, &journal.target, || Ok(()))
        .unwrap();
    let before = current_image(&store, &f.cred, StorageMode::Keyring).unwrap();
    let changed = f
        .paths
        .clone()
        .with_agy_app_storage(Some(f._dir.path().join("unrelated-app.json")));
    let writes = f.cred.writes.get();
    let deletes = f.cred.deletes.get();
    // A historical journal has no common fence yet. The wrong path must
    // not contaminate the shared WCM scope and block the correct recovery.
    assert!(matches!(
        recover_with(&changed, &f.cred),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert!(has_pending_tx(&f.paths.data_dir).unwrap());
    assert_eq!(f.cred.writes.get(), writes);
    assert_eq!(f.cred.deletes.get(), deletes);
    assert!(!changed.agy_app_storage_path().unwrap().exists());
    assert!(current_image(&store, &f.cred, StorageMode::Keyring).unwrap() == before);
    {
        let guard = native_lease(&changed, SharedNativeScope::Windows, true).unwrap();
        assert!(!guard.has_pending().unwrap());
    }
    {
        let guard = native_lease(&f.paths, SharedNativeScope::Windows, true).unwrap();
        assert!(!guard.has_pending().unwrap());
    }
    assert!(recover_with(&f.paths, &f.cred).unwrap().recovered);
    f.assert_restored();
    let guard = native_lease(&f.paths, SharedNativeScope::Windows, true).unwrap();
    assert!(!guard.has_pending().unwrap());
}

#[test]
fn unknown_exit_writeback_from_other_identity_and_route_is_never_adopted() {
    for difference in 0..4 {
        let f = Fixture::new();
        let mut foreign = token("third-party-exit-grant");
        match difference {
            0 => foreign.id_token = Some("header.eyJzdWIiOiJvdGhlciJ9.signature".into()),
            1 => foreign.project_id = Some("foreign-gcp-project".into()),
            2 => foreign.id_token = None,
            3 => foreign.auth_method = None,
            _ => unreachable!(),
        }
        let raw = credential_blob(&foreign).unwrap();
        let on_exit = |_| f.writeback(&raw);
        let processes = MockProcesses {
            running: RefCell::new(vec![desktop(), language_server(12, 10)]),
            on_exit: Some(&on_exit),
            ..Default::default()
        };
        assert!(matches!(
            f.switch(&processes, false, false),
            Err(CoreError::RecoveryRequired(_))
        ));
        f.assert_live_token(&raw);
        let writes = f.cred.writes.get();
        assert!(matches!(
            recover_with(&f.paths, &f.cred),
            Err(CoreError::RecoveryRequired(_))
        ));
        f.assert_live_token(&raw);
        assert_eq!(f.cred.writes.get(), writes);
        assert!(has_pending_tx(&f.paths.data_dir).unwrap());
    }
}

#[test]
fn stopped_cli_rotation_is_archived_before_first_write_and_not_rolled_back_to_stale_grant() {
    let f = Fixture::with_target(business_token(NEW));
    let rotated = credential_blob(&token(ROTATED)).unwrap();
    let on_exit = |_| f.writeback(&rotated);
    let processes = MockProcesses {
        running: RefCell::new(vec![independent_agy()]),
        on_exit: Some(&on_exit),
        ..Default::default()
    };
    f.cred.fail_write.set(1);
    let error = f.switch(&processes, true, false).unwrap_err();
    assert!(matches!(error, CoreError::CommandFailed(_)));
    f.assert_live_token(&rotated);
    let store = AgyStore::new(&f.paths);
    let vault = store.load().unwrap();
    assert!(vault
        .active
        .as_ref()
        .is_some_and(|a| a.credential_id == f.old_active.credential_id
            && a.backed_up_refresh_hash == refresh_hash(&token(ROTATED))));
    assert!(vault
        .slot(&f.old_active.credential_id)
        .is_some_and(|s| s.token_payload == token(ROTATED)));
    assert!(!has_pending_tx(&f.paths.data_dir).unwrap());
}

#[test]
fn prewrite_rotation_with_two_same_route_grants_has_no_unique_owner() {
    let f = Fixture::new();
    let rotated = credential_blob(&token(ROTATED)).unwrap();
    let on_exit = |_| f.writeback(&rotated);
    let processes = MockProcesses {
        running: RefCell::new(vec![independent_agy()]),
        on_exit: Some(&on_exit),
        ..Default::default()
    };
    assert!(matches!(
        f.switch(&processes, true, false),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert_eq!(f.cred.writes.get(), 0);
    f.assert_live_token(&rotated);
    let vault = AgyStore::new(&f.paths).load().unwrap();
    assert!(vault
        .slot(&f.old_active.credential_id)
        .is_some_and(|s| s.token_payload == token(OLD)));
    assert!(vault
        .slot(&f.target_id)
        .is_some_and(|s| s.token_payload == token(NEW)));
    assert!(matches!(
        recover_with(&f.paths, &f.cred),
        Err(CoreError::RecoveryRequired(_))
    ));
    f.assert_live_token(&rotated);
    assert!(has_pending_tx(&f.paths.data_dir).unwrap());
}

#[test]
fn same_hash_or_historical_grant_never_skips_conflicting_identity_or_route() {
    for historical in [false, true] {
        for difference in 0..6 {
            let mut target = business_token(NEW);
            target.wif_provider = Some("fixture-wif-original".into());
            let f = Fixture::with_target(target.clone());
            let store = AgyStore::new(&f.paths);
            let mut original = target.clone();
            if historical {
                original.token.refresh_token = "fixture-previous-grant".into();
                let raw = credential_blob(&original).unwrap();
                let mut vault = store.load().unwrap();
                vault.active = Some(ActiveAgyRecord::new(
                    vault.slot(&f.target_id).unwrap(),
                    &original,
                    &raw,
                ));
                store.save(&vault).unwrap();
            }
            let mut foreign = original.clone();
            match difference {
                0 => foreign.id_token = Some("header.eyJzdWIiOiJvdGhlciJ9.signature".into()),
                1 => foreign.id_token_email = "new@example.test".into(),
                2 => foreign.location = Some("eu".into()),
                3 => foreign.wif_provider = Some("fixture-wif-other".into()),
                4 => foreign.id_token = None,
                5 => foreign.auth_method = None,
                _ => unreachable!(),
            }
            let raw = credential_blob(&foreign).unwrap();
            f.writeback(&raw);
            let processes = MockProcesses {
                running: RefCell::new(vec![independent_agy()]),
                ..Default::default()
            };
            for dry in [true, false] {
                assert!(matches!(
                    f.switch(&processes, true, dry),
                    Err(CoreError::PreflightBlocked { .. })
                ));
            }
            assert!(processes.terminated.borrow().is_empty());
            assert_eq!(f.cred.writes.get(), 0);
            assert_eq!(f.cred.deletes.get(), 0);
            f.assert_live_token(&raw);
            assert!(!has_pending_tx(&f.paths.data_dir).unwrap());
            assert!(store
                .load()
                .unwrap()
                .slot(&f.target_id)
                .is_some_and(|s| s.token_payload == target));
        }
    }
    // Positive exact same-route history can replace its own old grant without
    // inventing another saved account.
    let mut target = business_token(NEW);
    target.wif_provider = Some("fixture-wif-original".into());
    let f = Fixture::with_target(target.clone());
    let store = AgyStore::new(&f.paths);
    let mut original = target.clone();
    original.token.refresh_token = "fixture-previous-grant".into();
    let raw = credential_blob(&original).unwrap();
    let mut vault = store.load().unwrap();
    vault.active = Some(ActiveAgyRecord::new(
        vault.slot(&f.target_id).unwrap(),
        &original,
        &raw,
    ));
    store.save(&vault).unwrap();
    f.writeback(&raw);
    f.switch(&MockProcesses::default(), false, false).unwrap();
    f.assert_live_token(&credential_blob(&target).unwrap());
    assert_eq!(store.load().unwrap().credentials.len(), 2);
}

#[test]
fn unclassified_related_writers_block_all_switch_modes_and_recovery_without_termination() {
    for candidate in [
        language_server(41, 1),
        process(
            42,
            1,
            "Antigravity.exe",
            r"C:\Portable\custom-agy\Antigravity.exe",
        ),
        process(43, 1, "agy.exe", ""),
    ] {
        for mode in [StorageMode::Keyring, StorageMode::FileOnly] {
            let f = Fixture::new();
            let store = AgyStore::new(&f.paths);
            let processes = MockProcesses {
                running: RefCell::new(vec![candidate.clone()]),
                ..Default::default()
            };
            for dry_run in [true, false] {
                assert!(matches!(
                    switch_with_options(
                        &f.paths,
                        &f.target_id,
                        SwitchOptions {
                            force_stop_external: true,
                            dry_run,
                            expected: None
                        },
                        &f.cred,
                        &processes,
                        mode
                    ),
                    Err(CoreError::PreflightBlocked { .. })
                ));
            }
            assert!(processes.terminated.borrow().is_empty());
            assert_eq!(f.cred.reads.get(), 0);
            assert_eq!(f.cred.writes.get(), 0);
            f.assert_restored();
            let journal = f.journal(mode, AgyTxPhase::Writing);
            journal.persist(&store).unwrap();
            journal
                .transition(&store, &f.cred, &journal.target, || Ok(()))
                .unwrap();
            let before = current_image(&store, &f.cred, mode).unwrap();
            let writes = f.cred.writes.get();
            let deletes = f.cred.deletes.get();
            let configured = if mode == StorageMode::Keyring {
                ConfiguredFileMode::Disabled
            } else {
                ConfiguredFileMode::Enabled
            };
            assert!(recover_with_mode(&f.paths, &f.cred, mode, || configured, &processes).is_err());
            assert!(current_image(&store, &f.cred, mode).unwrap() == before);
            assert_eq!(f.cred.writes.get(), writes);
            assert_eq!(f.cred.deletes.get(), deletes);
            assert!(processes.terminated.borrow().is_empty());
            assert!(has_pending_tx(&f.paths.data_dir).unwrap());
        }
    }
}

#[test]
fn pending_target_blocks_ordinary_windows_switch_before_native_reads_or_process_stop() {
    let f = Fixture::new();
    let store = AgyStore::new(&f.paths);
    let mut vault = store.load().unwrap();
    let old = vault.slot(&f.target_id).unwrap().refresh_hash.clone();
    vault
        .pending_refresh
        .insert(old, token("fixture-pending-replacement"));
    store.save(&vault).unwrap();
    let processes = MockProcesses {
        running: RefCell::new(vec![independent_agy()]),
        ..Default::default()
    };
    for dry in [true, false] {
        assert!(matches!(
            f.switch(&processes, true, dry),
            Err(CoreError::PreflightBlocked { .. })
        ));
    }
    assert!(processes.terminated.borrow().is_empty());
    assert_eq!(f.cred.reads.get(), 0);
    assert_eq!(f.cred.writes.get(), 0);
    assert_eq!(f.cred.deletes.get(), 0);
    assert!(!has_pending_tx(&f.paths.data_dir).unwrap());
}

#[test]
fn ordinary_windows_switch_and_recovery_share_native_fence_across_data_directories() {
    let f = Fixture::new();
    let mut alternate = f.paths.clone();
    alternate.data_dir = f._dir.path().join("alternate-data");
    let snapshot = AgyStore::new(&f.paths).load().unwrap();
    AgyStore::new(&alternate).save(&snapshot).unwrap();
    let processes = MockProcesses::default();
    let switch_other = |dry_run| {
        switch_with(
            &alternate,
            &f.target_id,
            false,
            dry_run,
            &f.cred,
            &processes,
        )
    };
    let lease = native_lease(&f.paths, SharedNativeScope::Windows, true).unwrap();
    assert!(matches!(
        switch_other(true),
        Err(CoreError::PreflightBlocked { .. })
    ));
    assert!(matches!(
        switch_other(false),
        Err(CoreError::PreflightBlocked { .. })
    ));
    assert!(recover_with(&alternate, &f.cred).is_err());
    assert_eq!(f.cred.reads.get(), 0);
    assert_eq!(f.cred.writes.get(), 0);
    lease.mark_pending().unwrap();
    drop(lease);
    assert!(matches!(
        switch_other(true),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert!(matches!(
        switch_other(false),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert!(matches!(
        recover_with(&alternate, &f.cred),
        Err(CoreError::RecoveryRequired(_))
    ));
    let changed_scope = f
        .paths
        .clone()
        .with_agy_app_storage(Some(f._dir.path().join("different-app-storage.json")));
    assert!(matches!(
        recover_with(&changed_scope, &f.cred),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert!(f.switch(&processes, false, false).is_err()); // Same owner cannot start another write either.
    assert_eq!(f.cred.reads.get(), 0);
    assert_eq!(f.cred.writes.get(), 0);
    let recovered = recover_with(&f.paths, &f.cred).unwrap();
    assert!(recovered.message.contains("coordination record"));
    assert_eq!(f.cred.reads.get(), 0);
    assert_eq!(f.cred.writes.get(), 0);
    assert!(switch_other(true).unwrap().dry_run);
    switch_other(false).unwrap();
    f.assert_live_token(&credential_blob(&token(NEW)).unwrap());
    assert!(!has_pending_tx(&alternate.data_dir).unwrap());
    let guard = native_lease(&f.paths, SharedNativeScope::Windows, true).unwrap();
    assert!(guard.require_clear().is_ok());
}

#[test]
fn distinct_native_paths_do_not_bypass_the_same_windows_principal_wcm_resource() {
    use crate::native_lock::{NativeLockSet, NativeResource};
    let f = Fixture::new();
    let fixture_home = f.paths.codex_accounts_root.parent().unwrap();
    let other = Paths::from_dirs(
        f._dir.path().join("other-home"),
        f._dir.path().join("other-data"),
        None,
        None,
    );
    let first_resources =
        super::super::slots::native_resources(&f.paths, SharedNativeScope::Windows).unwrap();
    let second_resources =
        super::super::slots::native_resources(&other, SharedNativeScope::Windows).unwrap();
    let held = NativeLockSet::acquire(&f.paths.data_dir, fixture_home, &first_resources).unwrap();
    // Same synthetic OS principal, despite different real .gemini directories.
    assert!(NativeLockSet::acquire(&other.data_dir, fixture_home, &second_resources).is_err());
    let independent = NativeResource::directory(&other.gemini_dir()).unwrap();
    assert!(NativeLockSet::acquire(&other.data_dir, fixture_home, &[independent]).is_ok());
    drop(held);
    assert!(NativeLockSet::acquire(&other.data_dir, fixture_home, &second_resources).is_ok());
}

#[test]
fn recovery_rejects_stale_or_unknown_configuration_and_running_writers_without_mutation() {
    let f = Fixture::new();
    let path = f.paths.data_dir.join(crate::agy::TX_FILE);
    let original = f.file(TOKEN_PATH).unwrap();
    for (mode, conflicting, matching) in [
        (
            StorageMode::Keyring,
            ConfiguredFileMode::Enabled,
            ConfiguredFileMode::Disabled,
        ),
        (
            StorageMode::FileOnly,
            ConfiguredFileMode::Disabled,
            ConfiguredFileMode::Enabled,
        ),
    ] {
        let journal = serde_json::to_vec(&json!({
            "version": 1, "platform": mode.journal_platform(), "phase": "writing",
            "recovery_required": true, "payload_b64": "synthetic-invalid-payload",
        }))
        .unwrap();
        atomic_write(&path, &journal).unwrap();
        for configured in [conflicting, ConfiguredFileMode::Unknown] {
            assert!(matches!(
                recover_with_mode(
                    &f.paths,
                    &f.cred,
                    mode,
                    || configured,
                    &MockProcesses::default()
                ),
                Err(CoreError::RecoveryRequired(_))
            ));
        }
        let running = MockProcesses {
            running: RefCell::new(vec![desktop(), language_server(12, 10)]),
            ..Default::default()
        };
        assert!(matches!(
            recover_with_mode(&f.paths, &f.cred, mode, || matching, &running),
            Err(CoreError::RecoveryRequired(_))
        ));
        assert!(running.terminated.borrow().is_empty());
        assert_eq!(fs::read(&path).unwrap(), journal);
        assert_eq!(f.file(TOKEN_PATH).unwrap(), original);
        assert_eq!(f.cred.reads.get(), 0);
        assert_eq!(f.cred.writes.get(), 0);
        assert_eq!(f.cred.deletes.get(), 0);
    }
}

#[test]
fn previous_layout_is_never_reused_and_access_expiry_is_only_local_evidence() {
    let f = Fixture::new();
    f.cred.blob.replace(None);
    for path in [TOKEN_PATH, JETSKI_TOKEN_PATH] {
        remove_file(&f.paths.gemini_dir().join(path)).unwrap();
    }
    let previous = f
        .paths
        .gemini_dir()
        .join("antigravity-cli/antigravity-oauth-token");
    atomic_write(&previous, b"synthetic old content, not parsed").unwrap();
    assert!(matches!(
        read_active_with(&f.paths, &f.cred, StorageMode::FileOnly),
        Err(CoreError::CredentialInvalid(_))
    ));
    assert_eq!(f.cred.reads.get(), 0);
    let mut local = token(OLD);
    local.token.access_token = "synthetic-access".into();
    local.token.expiry = "2020-01-01T00:00:00Z".into();
    atomic_write(
        &f.paths.gemini_dir().join(TOKEN_PATH),
        &credential_blob(&local).unwrap(),
    )
    .unwrap();
    let details = service_with_mode(
        &f.paths,
        ServiceAction::Status,
        None,
        &f.cred,
        &MockProcesses::default(),
        StorageMode::FileOnly,
        ConfiguredFileMode::Enabled,
    )
    .unwrap()
    .details
    .unwrap();
    assert_eq!(
        details["credential_sync"]["previous_file_layout_present"],
        true
    );
    assert_eq!(
        details["credential_sync"]["cli_token"]["access_expiry"],
        "expired"
    );
    assert_eq!(details["credential_sync"]["active_state"], "valid");
    assert_eq!(f.cred.writes.get(), 0);
    assert_eq!(f.cred.deletes.get(), 0);
}

#[test]
fn switch_and_recovery_share_the_confirmed_configuration_matrix() {
    use ConfiguredFileMode::*;
    use StorageMode::*;
    for (mode, configured, expected) in [
        (Keyring, Enabled, Some(false)),
        (Keyring, Disabled, Some(true)),
        (Keyring, Unset, Some(true)),
        (Keyring, Unknown, None),
        (FileOnly, Enabled, Some(true)),
        (FileOnly, Disabled, Some(false)),
        (FileOnly, Unset, Some(false)),
        (FileOnly, Unknown, None),
    ] {
        assert_eq!(configured.matches(mode), expected);
        let f = Fixture::new();
        let processes = MockProcesses::default();
        let options = SwitchOptions {
            force_stop_external: false,
            dry_run: false,
            expected: None,
        };
        let path = f.paths.data_dir.join(crate::agy::TX_FILE);
        if expected == Some(true) {
            // Exact partial-written state under a durable proof for this mode.
            let guarded = f.journal(mode, AgyTxPhase::Writing);
            guarded.persist(&AgyStore::new(&f.paths)).unwrap();
            if mode == StorageMode::Keyring {
                f.cred
                    .blob
                    .replace(decode_snapshot(guarded.target.native[0].as_deref()).unwrap());
            } else {
                f.cred.forbid_wcm.set(true);
                atomic_write(
                    &f.paths.gemini_dir().join(TOKEN_PATH),
                    &decode_snapshot(guarded.target.native[1].as_deref())
                        .unwrap()
                        .unwrap(),
                )
                .unwrap();
            }
            let journal = read_tx(&f.paths.data_dir).unwrap().unwrap();
            assert_eq!(journal.platform, mode.journal_platform());
            let recovered =
                recover_with_mode(&f.paths, &f.cred, mode, || configured, &processes).unwrap();
            assert!(recovered.recovered);
            f.assert_restored();
        } else {
            assert!(matches!(
                switch_with_configuration(
                    &f.paths,
                    &f.target_id,
                    options,
                    &f.cred,
                    &processes,
                    mode,
                    configured
                ),
                Err(CoreError::PreflightBlocked { .. })
            ));
            f.assert_restored();
            // A matching layout does not override an incompatible or unknown
            // configuration, even when the journal exists.
            let journal = serde_json::to_vec(&json!({
                "version": 1, "platform": mode.journal_platform(), "phase": "writing",
                "recovery_required": true, "payload_b64": "synthetic-invalid-payload",
            }))
            .unwrap();
            atomic_write(&path, &journal).unwrap();
            assert!(matches!(
                recover_with_mode(&f.paths, &f.cred, mode, || configured, &processes),
                Err(CoreError::RecoveryRequired(_))
            ));
            assert_eq!(fs::read(&path).unwrap(), journal);
            assert_eq!(f.file(TOKEN_PATH).as_deref(), Some(f.old_cli.as_slice()));
            assert_eq!(
                f.file(JETSKI_TOKEN_PATH).as_deref(),
                Some(f.old_jetski.as_slice())
            );
            assert_eq!(f.cred.blob.borrow().as_deref(), Some(f.old_cred.as_slice()));
            assert_eq!(f.cred.reads.get(), 0);
            assert_eq!(f.cred.writes.get(), 0);
            assert_eq!(f.cred.deletes.get(), 0);
            assert!(processes.terminated.borrow().is_empty());
        }
    }
}

#[test]
fn quota_file_only_gate_ignores_wcm_but_refuses_conflicting_or_mismatched_files() {
    let f = Fixture::new();
    assert!(read_quota_active_with(
        &f.paths,
        &f.cred,
        StorageMode::FileOnly,
        ConfiguredFileMode::Disabled
    )
    .is_err());
    f.cred.forbid_wcm.set(true);
    assert!(read_quota_active_with(
        &f.paths,
        &f.cred,
        StorageMode::FileOnly,
        ConfiguredFileMode::Enabled
    )
    .unwrap()
    .is_some());
    assert_eq!(f.cred.blob.borrow().as_deref(), Some(f.old_cred.as_slice()));
    assert_eq!(f.cred.reads.get(), 0);
    fs::write(
        f.paths.gemini_dir().join(TOKEN_PATH),
        credential_blob(&token("conflicting-fake")).unwrap(),
    )
    .unwrap();
    assert!(read_quota_active_with(
        &f.paths,
        &f.cred,
        StorageMode::FileOnly,
        ConfiguredFileMode::Enabled
    )
    .is_err());
    assert_eq!(f.cred.writes.get(), 0);
    assert_eq!(f.cred.deletes.get(), 0);
}

#[test]
fn labeled_credential_disagreements_report_sources_and_categories_without_values() {
    use acct_protocol::{AgyConflictReason as R, AgyCredentialSource as S};
    let mut cli = token("fixture-cli-not-output");
    cli.auth_method = Some(slots::AuthMethod::Gcp);
    cli.project_id = Some("fixture-project-not-output".into());
    cli.location = Some("eu".into());
    cli.license_type = Some("fixture-payg".into());
    let mut desktop = cli.clone();
    desktop.location = Some("us".into());
    desktop.license_type = Some("fixture-enterprise".into());
    let mut manager = cli.clone();
    manager.token.refresh_token = "fixture-keyring-not-output".into();
    let error = select_active_sources_labeled([
        (S::CredentialManager, Some(encode_json(&manager).unwrap())),
        (S::UnifiedCli, Some(encode_json(&cli).unwrap())),
        (S::UnifiedDesktop, Some(encode_json(&desktop).unwrap())),
    ])
    .unwrap_err();
    let CoreError::PreflightBlocked {
        message,
        details: Some(details),
    } = error
    else {
        panic!("expected typed conflict")
    };
    assert_eq!(message, STORAGE_CONFLICT_MESSAGE);
    let conflicts: Vec<AgyCredentialConflict> =
        serde_json::from_value(details["agy_conflicts"].clone()).unwrap();
    assert!(conflicts.iter().any(|c| c.left == S::CredentialManager
        && c.right == Some(S::UnifiedCli)
        && c.reasons.contains(&R::RefreshGrantMismatch)));
    assert!(conflicts.iter().any(|c| c.left == S::UnifiedCli
        && c.right == Some(S::UnifiedDesktop)
        && c.reasons.contains(&R::RegionMismatch)
        && c.reasons.contains(&R::LicenseTypeMismatch)));
    let serialized = details.to_string();
    for value in [
        "fixture-cli-not-output",
        "fixture-keyring-not-output",
        "fixture-project-not-output",
        "fixture-payg",
        "fixture-enterprise",
        "test@example.test",
    ] {
        assert!(!serialized.contains(value));
    }
}

#[test]
fn matching_refresh_subject_and_project_do_not_mask_wif_or_explicit_method_conflict() {
    use acct_protocol::{AgyConflictReason as R, AgyCredentialSource as S};
    let mut cli = token("fixture-shared-refresh");
    cli.auth_method = Some(slots::AuthMethod::Gcp);
    cli.project_id = Some("fixture-project".into());
    cli.location = Some("eu".into());
    cli.wif_provider = Some("fixture-private-wif-one".into());
    let mut desktop = cli.clone();
    desktop.wif_provider = Some("fixture-private-wif-two".into());
    let error = select_active_sources_labeled([
        (S::UnifiedCli, Some(encode_json(&cli).unwrap())),
        (S::UnifiedDesktop, Some(encode_json(&desktop).unwrap())),
    ])
    .unwrap_err();
    let details = error.error_info().details.unwrap();
    let conflicts: Vec<AgyCredentialConflict> =
        serde_json::from_value(details["agy_conflicts"].clone()).unwrap();
    assert_eq!(conflicts[0].reasons, vec![R::BillingRouteMismatch]);
    assert!(!details.to_string().contains("fixture-private-wif"));
    let consumer = token("fixture-shared-refresh");
    let mut other = consumer.clone();
    other.auth_method = Some(slots::AuthMethod::Other("fixture-explicit-unknown".into()));
    assert!(credential_conflict_reasons(&consumer, &other).contains(&R::BillingRouteMismatch));
    other.auth_method = None;
    assert!(!credential_conflict_reasons(&consumer, &other).contains(&R::BillingRouteMismatch));
}

#[test]
fn former_file_only_journals_are_preserved_without_wcm_access() {
    for platform in [
        "windows-unified-file-guarded",
        "windows-unified-file-repair",
    ] {
        let f = Fixture::new();
        f.cred.forbid_wcm.set(true);
        let path = f.paths.data_dir.join(crate::agy::TX_FILE);
        let raw = encode_json(&json!({
            "version": 1, "platform": platform, "phase": "writing",
            "recovery_required": true, "payload_b64": "synthetic-old-proof"
        }))
        .unwrap();
        atomic_write(&path, &raw).unwrap();
        let err = recover_with_mode(
            &f.paths,
            &f.cred,
            StorageMode::FileOnly,
            || ConfiguredFileMode::Enabled,
            &MockProcesses::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("interactive Windows desktop"));
        assert_eq!(fs::read(&path).unwrap(), raw);
        assert_eq!(f.cred.blob.borrow().as_deref(), Some(f.old_cred.as_slice()));
        assert_eq!(f.file(TOKEN_PATH).as_deref(), Some(f.old_cli.as_slice()));
    }
}

#[test]
fn new_file_only_review_dispatches_without_querying_wcm() {
    use crate::app::agy_switch_intent::Check;
    let f = Fixture::new();
    f.cred.forbid_wcm.set(true);
    let processes = MockProcesses::default();
    let request = windows_intent_request(&f, false, false);
    let mut preview = Check::test_prepare(&request);
    let inspected = switch_intent_with(
        &f.paths,
        &mut preview,
        &f.cred,
        &processes,
        StorageMode::FileOnly,
        &|| ConfiguredFileMode::Enabled,
    )
    .unwrap();
    assert!(inspected.dry_run);
    let result = switch_intent_with(
        &f.paths,
        &mut preview.into_test_commit(),
        &f.cred,
        &processes,
        StorageMode::FileOnly,
        &|| ConfiguredFileMode::Enabled,
    )
    .unwrap();
    assert!(!result.dry_run);
    assert_eq!(f.cred.blob.borrow().as_deref(), Some(f.old_cred.as_slice()));
    assert_eq!(f.cred.reads.get(), 0);
    assert_eq!(f.cred.writes.get(), 0);
    assert_eq!(f.cred.deletes.get(), 0);
}
