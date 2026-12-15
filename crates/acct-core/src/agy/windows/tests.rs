use std::{
    cell::{Cell, RefCell},
    fs,
};

use tempfile::TempDir;

use super::*;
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
    fail_write: Cell<usize>,
}

impl WindowsCredStore for MockCredStore {
    fn read(&self, target: &str) -> Result<Option<Vec<u8>>, CoreError> {
        assert_eq!(target, CREDENTIAL_TARGET);
        self.reads.set(self.reads.get() + 1);
        if self.reads.get() == self.wrong_read.get() {
            return Ok(Some(credential_blob(&token("wrong-read-back")).unwrap()));
        }
        Ok(self.blob.borrow().clone())
    }

    fn write(&self, target: &str, blob: &[u8]) -> Result<(), CoreError> {
        assert_eq!(target, CREDENTIAL_TARGET);
        validate_cred_blob(blob)?;
        self.writes.set(self.writes.get() + 1);
        if self.writes.get() == self.fail_write.get() {
            return Err(CoreError::CommandFailed(
                "Injected Credential Manager write failure".into(),
            ));
        }
        self.blob.replace(Some(blob.to_vec()));
        Ok(())
    }

    fn delete(&self, target: &str) -> Result<(), CoreError> {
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

    fn terminate(&self, pid: u32) -> Result<(), CoreError> {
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

fn token(refresh: &str) -> AgyOAuthTokenFile {
    parse_cli_token(
        &serde_json::to_vec(&json!({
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
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let paths = Paths::from_dirs(dir.path().join("home"), dir.path().join("data"), None, None);
        let original = token(OLD);
        let import_path = dir.path().join("import.json");
        let old_cred = credential_blob(&original).unwrap();
        atomic_write(&import_path, &old_cred).unwrap();
        slots::import(&paths, &import_path, Some("account")).unwrap();
        atomic_write(&import_path, &credential_blob(&token(NEW)).unwrap()).unwrap();
        slots::import(&paths, &import_path, None).unwrap();

        let store = AgyStore::new(&paths);
        let _lock = store.lock_clear().unwrap();
        let mut vault = store.load().unwrap();
        let old_jetski = serde_json::to_vec_pretty(&original).unwrap();
        let mut old_cli = old_cred.clone();
        old_cli.push(b'\n');
        let old_active = ActiveAgyRecord::new(&vault.credentials[0], &original, &old_cred);
        vault.active = Some(old_active.clone());
        store.save(&vault).unwrap();
        let target_id = vault.credentials[1].credential_id.clone();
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

#[test]
fn independent_cli_blocks_without_force_and_dry_run_leaves_everything_intact() {
    let fixture = Fixture::new();
    let processes = MockProcesses {
        running: RefCell::new(vec![
            desktop(),
            independent_agy(),
            process(21, 10, "agy.exe", ""),
        ]),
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
    assert_eq!(fixture.cred.reads.get(), 0);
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
    let outgoing = credential_blob(&token(ROTATED)).unwrap();
    let selected = credential_blob(&token(NEW)).unwrap();
    let on_exit = |pid| {
        assert_eq!(pid, 12);
        assert_eq!(
            read_tx_summary(&fixture.paths.data_dir).unwrap(),
            Some(("writing".into(), false))
        );
        fixture.assert_live_token(&selected);
        fixture.writeback(&outgoing);
    };
    let processes = MockProcesses {
        running: RefCell::new(vec![
            desktop(),
            language_server(12, 10),
            unrelated_language_server(10),
        ]),
        on_exit: Some(&on_exit),
        respawn: Some((100, language_server(16, 10))),
        ..Default::default()
    };
    fixture.switch(&processes, false, false).unwrap();
    assert_eq!(*processes.terminated.borrow(), [12]);
    assert_eq!(processes.now.get(), 100);
    assert_eq!(fixture.cred.writes.get(), 2);
    assert_eq!(fixture.cred.reads.get(), 4);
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
            == parse_cli_token(&outgoing).unwrap()
    );
    assert!(!has_pending_tx(&fixture.paths.data_dir).unwrap());
}

#[test]
fn initial_and_post_exit_read_back_mismatches_roll_back() {
    for (wrong_read, writes) in [(2, 2), (4, 3)] {
        let fixture = Fixture::new();
        fixture.cred.wrong_read.set(wrong_read);
        let processes = MockProcesses {
            running: RefCell::new(vec![desktop(), language_server(12, 10)]),
            ..Default::default()
        };
        let error = fixture.switch(&processes, false, false).unwrap_err();
        assert!(matches!(error, CoreError::CommandFailed(_)));
        assert!(error.to_string().contains("read-back"));
        assert_eq!(fixture.cred.writes.get(), writes);
        fixture.assert_restored();
    }
}

#[test]
fn failed_rollback_marks_journal_and_recovery_restores_exit_time_rotation() {
    let fixture = Fixture::new();
    fixture.cred.wrong_read.set(4);
    fixture.cred.fail_write.set(3);
    let rotated = credential_blob(&token(ROTATED)).unwrap();
    let on_exit = |_| fixture.writeback(&rotated);
    let processes = MockProcesses {
        running: RefCell::new(vec![desktop(), language_server(12, 10)]),
        on_exit: Some(&on_exit),
        ..Default::default()
    };
    let error = fixture.switch(&processes, false, false).unwrap_err();
    assert!(matches!(error, CoreError::RecoveryRequired(_)));
    assert_eq!(
        read_tx_summary(&fixture.paths.data_dir).unwrap(),
        Some(("writing".into(), true))
    );
    assert_eq!(
        fixture.file(TOKEN_PATH).as_deref(),
        Some(rotated.as_slice())
    );
    assert_eq!(
        fixture.file(JETSKI_TOKEN_PATH).as_deref(),
        Some(rotated.as_slice())
    );
    assert!(matches!(
        fixture.switch(&processes, true, false),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert_eq!(fixture.cred.writes.get(), 3);

    let recovered = recover_with(&fixture.paths, &fixture.cred).unwrap();
    assert!(recovered.recovered);
    assert_eq!(recovered.status, "recovered");
    fixture.assert_live_token(&rotated);
    let vault = AgyStore::new(&fixture.paths).load().unwrap();
    assert!(vault.active.as_ref() == Some(&fixture.old_active));
    assert_eq!(
        vault
            .slot(&fixture.old_active.credential_id)
            .unwrap()
            .token_payload
            .token
            .refresh_token,
        ROTATED
    );
    assert!(!has_pending_tx(&fixture.paths.data_dir).unwrap());
    assert!(
        !recover_with(&fixture.paths, &fixture.cred)
            .unwrap()
            .recovered
    );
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

    fn use_business_target(&self) {
        let store = AgyStore::new(&self.paths);
        let _lock = store.lock_clear().unwrap();
        let mut vault = store.load().unwrap();
        vault
            .update_token(&self.target_id, business_token(NEW))
            .unwrap();
        store.save(&vault).unwrap();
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
        let mut fixture = Fixture::new();
        let path = fixture.with_app_storage(APP_STORAGE.as_bytes());
        if business {
            fixture.use_business_target();
        }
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
fn failed_switch_restores_the_app_storage_onboarding_keys() {
    let mut fixture = Fixture::new();
    let path = fixture.with_app_storage(APP_STORAGE.as_bytes());
    fixture.use_business_target();
    let processes = MockProcesses {
        running: RefCell::new(vec![desktop(), language_server(12, 10)]),
        keep_alive: true,
        ..Default::default()
    };
    let error = fixture.switch(&processes, false, false).unwrap_err();
    assert!(error
        .to_string()
        .contains("waiting for Antigravity language servers to exit"));
    assert_eq!(app_storage_state(&path), app_storage_fixture());
    fixture.assert_restored();
}

#[test]
fn recovery_journals_only_the_owned_onboarding_keys() {
    let mut fixture = Fixture::new();
    let path = fixture.with_app_storage(APP_STORAGE.as_bytes());
    fixture.use_business_target();
    fixture.cred.wrong_read.set(4);
    fixture.cred.fail_write.set(3);
    let processes = MockProcesses {
        running: RefCell::new(vec![desktop(), language_server(12, 10)]),
        ..Default::default()
    };
    let error = fixture.switch(&processes, false, false).unwrap_err();
    assert!(matches!(error, CoreError::RecoveryRequired(_)));
    let record = read_tx(&fixture.paths.data_dir).unwrap().unwrap();
    let payload = record
        .payload(&AgyStore::new(&fixture.paths).crypto)
        .unwrap();
    assert!(payload.app_storage_existed);
    assert!(payload.original_app_storage_b64.is_none());
    assert_eq!(
        payload.app_storage_prev_username,
        Some(super::super::SavedAppStorageValue::Present(
            serde_json::Value::from("old@example.test")
        ))
    );
    assert_eq!(
        payload.app_storage_prev_gcp_tos,
        Some(super::super::SavedAppStorageValue::Present(
            serde_json::Value::from("false")
        ))
    );
    // Recovery only undoes writes the switch itself left behind.
    assert_eq!(
        payload.app_storage_written_username,
        Some(super::super::SavedAppStorageValue::Present(
            serde_json::Value::from("test@example.test")
        ))
    );
    assert_eq!(
        payload.app_storage_written_gcp_tos,
        Some(super::super::SavedAppStorageValue::Present(
            serde_json::Value::from("true")
        ))
    );
    let recovered = recover_with(&fixture.paths, &fixture.cred).unwrap();
    assert!(recovered.recovered);
    assert_eq!(app_storage_state(&path), app_storage_fixture());
}

#[test]
fn recovery_keeps_unrelated_settings_changed_while_the_switch_is_pending() {
    let mut fixture = Fixture::new();
    let path = fixture.with_app_storage(APP_STORAGE.as_bytes());
    fixture.use_business_target();
    fixture.cred.wrong_read.set(4);
    fixture.cred.fail_write.set(3);
    let processes = MockProcesses {
        running: RefCell::new(vec![desktop(), language_server(12, 10)]),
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
    let mut fixture = Fixture::new();
    let path = fixture.with_app_storage(br#"{"telemetry":{"enabled":true}}"#);
    fixture.use_business_target();
    let processes = MockProcesses {
        running: RefCell::new(vec![desktop(), language_server(12, 10)]),
        keep_alive: true,
        ..Default::default()
    };
    assert!(fixture.switch(&processes, false, false).is_err());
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
    let before = crate::agy::slots::read_windows_token(&f.paths, &f.cred).unwrap();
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
