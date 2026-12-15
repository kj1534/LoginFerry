use std::cell::{Cell, RefCell};

use rusqlite::Connection;

use super::*;
use crate::agy::{
    read_tx_summary,
    slots::{read_isolated_token, write_isolated_token, AgyOAuthTokenFile},
};

const EMAIL: &str = "test@example.test";
const SUBJECT: &str = "123";

fn command_output(stdout: impl Into<String>) -> CommandOutput {
    (0, stdout.into(), String::new())
}

type ControlHook<'a> = dyn FnMut(&str) -> Result<(), CoreError> + 'a;

struct MockRuntime<'a> {
    active: Cell<&'static str>,
    load: Cell<&'static str>,
    processes: RefCell<Vec<ProcProcess>>,
    commands: RefCell<Vec<Vec<String>>>,
    signals: RefCell<Vec<(u32, bool)>>,
    clock: Cell<u64>,
    version: Cell<&'static str>,
    logs: &'static str,
    linger_output: Cell<Option<&'static str>>,
    linger_after_enable: Option<&'static str>,
    enable_linger_exit: Option<i32>,
    control: RefCell<Option<Box<ControlHook<'a>>>>,
    on_update: Option<Box<dyn Fn() + 'a>>,
    update_abort: Option<UpdateAbort>,
    replace_after_term: bool,
}

impl Default for MockRuntime<'_> {
    fn default() -> Self {
        Self {
            active: Cell::new("active"),
            load: Cell::new("loaded"),
            processes: RefCell::default(),
            commands: RefCell::default(),
            signals: RefCell::default(),
            clock: Cell::default(),
            version: Cell::new("agy 1.0"),
            logs: "token=fixture-secret\ndaemon message",
            linger_output: Cell::new(Some("no")),
            linger_after_enable: Some("yes"),
            enable_linger_exit: Some(0),
            control: RefCell::default(),
            on_update: None,
            update_abort: None,
            replace_after_term: false,
        }
    }
}

impl MockRuntime<'_> {
    fn controls(&self) -> Vec<String> {
        self.commands
            .borrow()
            .iter()
            .filter(|args| args.first().is_some_and(|arg| arg == "systemctl"))
            .filter(|args| args[2] != "show")
            .map(|args| args[2].clone())
            .collect()
    }
}

impl LinuxRuntime for MockRuntime<'_> {
    fn run_command(
        &self,
        program: &Path,
        args: &[&str],
        env: &[(&str, Option<&str>)],
        _: u64,
    ) -> Result<CommandOutput, CoreError> {
        let program = program.to_str().unwrap();
        assert!(env.is_empty());
        self.commands.borrow_mut().push(
            std::iter::once(program)
                .chain(args.iter().copied())
                .map(str::to_owned)
                .collect(),
        );
        match (program, args) {
            (
                "systemctl",
                ["--user", "show", SERVICE, "--property=ActiveState,SubState,MainPID,LoadState"],
            ) => {
                let active = self.active.get();
                let (sub, pid) = if active == "active" {
                    ("running", 42)
                } else {
                    ("dead", 0)
                };
                Ok(command_output(format!(
                    "ActiveState={active}\nSubState={sub}\nMainPID={pid}\nLoadState={}\n",
                    self.load.get()
                )))
            }
            ("systemctl", ["--user", operation, SERVICE]) => {
                if let Some(hook) = self.control.borrow_mut().as_mut() {
                    hook(operation)?;
                }
                self.active.set(match *operation {
                    "start" | "restart" => "active",
                    "stop" => "inactive",
                    _ => panic!("unexpected operation {operation}"),
                });
                Ok(command_output(""))
            }
            (
                "journalctl",
                ["--user", "-u", SERVICE, "-n", _, "--no-pager", "--output=short-iso"],
            ) => Ok(command_output(self.logs)),
            ("agy", ["--version"]) => Ok(command_output(self.version.get())),
            ("id", ["-un"]) => Ok(command_output("fixture-user\n")),
            ("loginctl", ["show-user", _, "-p", "Linger", "--value"]) => self
                .linger_output
                .get()
                .map(command_output)
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound).into()),
            ("loginctl", ["enable-linger", "fixture-user"]) => match self.enable_linger_exit {
                Some(0) => {
                    self.linger_output.set(self.linger_after_enable);
                    Ok(command_output(""))
                }
                Some(code) => Ok((code, String::new(), "permission denied".into())),
                None => Err(io::Error::from(io::ErrorKind::NotFound).into()),
            },
            _ => panic!("unexpected command {program} {args:?}"),
        }
    }

    fn run_update(&self, binary: &Path, timeout: u64) -> Result<UpdateOutcome, CoreError> {
        assert_eq!(binary, Path::new("agy"));
        assert_eq!(timeout, 180);
        self.commands
            .borrow_mut()
            .push(vec!["agy".into(), "update".into()]);
        if let Some(hook) = &self.on_update {
            hook();
        }
        self.version.set("agy 2.0");
        Ok(UpdateOutcome {
            exit_code: self.update_abort.is_none().then_some(0),
            lines: vec!["token=update-secret".into()],
            abort: self.update_abort,
        })
    }

    fn agy_path(&self) -> Result<PathBuf, CoreError> {
        Ok("agy".into())
    }

    fn list_proc_entries(&self) -> Result<Vec<ProcProcess>, CoreError> {
        Ok(self.processes.borrow().clone())
    }

    fn signal_process(&self, pid: u32, force: bool) -> Result<(), CoreError> {
        self.signals.borrow_mut().push((pid, force));
        let mut processes = self.processes.borrow_mut();
        if force {
            processes.retain(|process| process.pid != pid);
        } else if self.replace_after_term {
            processes
                .iter_mut()
                .find(|process| process.pid == pid)
                .unwrap()
                .start_time += 1;
        }
        Ok(())
    }

    fn sleep(&self, duration: Duration) {
        self.clock
            .set(self.clock.get() + duration.as_millis() as u64);
    }

    fn now_millis(&self) -> u64 {
        self.clock.get()
    }
}

struct Runner<F>(F);

impl<F: Fn(&Path) -> Result<(), CoreError>> AgyCliRunner for Runner<F> {
    fn refresh(&self, dir: &Path) -> Result<(), CoreError> {
        (self.0)(dir)
    }

    #[cfg(unix)]
    fn login(&self, _: &Path, _: bool) -> Result<(), CoreError> {
        panic!("switch should never run login")
    }
}

struct UserInfo;

impl UserInfoClient for UserInfo {
    fn userinfo(&self, access_token: &str) -> Result<AgyIdentity, CoreError> {
        assert_eq!(access_token, "verified-access");
        Ok(AgyIdentity {
            sub: SUBJECT.into(),
            email: EMAIL.into(),
        })
    }
}

fn fake_refresh(dir: &Path) -> Result<(), CoreError> {
    let mut token = read_isolated_token(dir)?.unwrap();
    assert!(token.token.access_token.is_empty());
    token.token.access_token = "verified-access".into();
    write_isolated_token(dir, &token)
}

fn fixture() -> (tempfile::TempDir, Paths) {
    let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = Paths::from_dirs(
        temp.path().join("home"),
        temp.path().join("data"),
        None,
        None,
    );
    (temp, paths)
}

fn activity_db(paths: &Paths) -> Connection {
    let path = paths.gemini_dir().join(DB_PATH);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let db = Connection::open(path).unwrap();
    db.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE conversation_summaries (
            conversation_id TEXT, workspace_uris TEXT, status TEXT,
            not_fully_idle INTEGER, last_modified_time INTEGER, title TEXT
         );",
    )
    .unwrap();
    db
}

fn external(pid: u32, cwd: &str) -> ProcProcess {
    ProcProcess {
        pid,
        start_time: 99,
        daemon: false,
        cwd: cwd.into(),
        conversation_id: None,
        conversation_title: None,
    }
}

fn fake_proc(root: &Path, pid: u32, state: char, comm: &str, cmdline: &str, cgroup: &str) {
    let path = root.join(pid.to_string());
    fs::create_dir(&path).unwrap();
    fs::write(
        path.join("stat"),
        format!("{pid} ({comm}) {state} {}99 999", "0 ".repeat(18)),
    )
    .unwrap();
    fs::write(path.join("cgroup"), cgroup).unwrap();
    fs::write(path.join("comm"), comm).unwrap();
    fs::write(path.join("cmdline"), cmdline).unwrap();
}

#[test]
fn proc_scanner_reads_start_times_arguments_and_daemon_membership() {
    let (temp, _) = fixture();
    let root = temp.path();
    fake_proc(root, 42, 'S', "daemon", "daemon\0", "");
    fake_proc(
        root,
        43,
        'S',
        "worker",
        "",
        &format!("0::/user.slice/{SERVICE}/child"),
    );
    fake_proc(root, 44, 'Z', "agy", "agy\0", "");
    fake_proc(
        root,
        45,
        'S',
        "name with ) inside",
        "/bin/agy\0--conversation\0one\0",
        "",
    );
    fake_proc(
        root,
        46,
        'S',
        "agy-cli",
        "wrapper\0--conversation=two\0",
        "",
    );
    fake_proc(root, 47, 'S', "agy", "/bin/python3\0backend.py\0", "");
    fake_proc(root, 48, 'S', "agy-backup", "agy-backup\0", "");
    fake_proc(
        root,
        49,
        'Z',
        "worker",
        "",
        &format!("0::/user.slice/{SERVICE}"),
    );
    fs::create_dir(root.join("self")).unwrap();
    let scan = scan_proc_dir(root, None, &["agy-cli".into()], 42).unwrap();
    assert_eq!(
        scan.iter()
            .map(|p| (p.pid, p.daemon, p.start_time))
            .collect::<Vec<_>>(),
        [
            (42, true, 99),
            (43, true, 99),
            (45, false, 99),
            (46, false, 99)
        ]
    );
    assert_eq!(scan[2].conversation_id.as_deref(), Some("one"));
    assert_eq!(scan[3].conversation_id.as_deref(), Some("two"));
}

#[test]
fn activity_matches_explicit_ids_and_unique_workspaces_in_uncheckpointed_wal() {
    let (_temp, paths) = fixture();
    let runtime = MockRuntime::default();
    let service = service_state(&runtime);
    assert_eq!(
        activity(&paths, &runtime, &service).state,
        ActivityState::Unknown
    );
    let db = activity_db(&paths);
    db.execute_batch(
        r#"INSERT INTO conversation_summaries VALUES
          ('a', '["file:///shared"]', 'RUNNING', 0, 1, 'first'),
          ('b', '["file:///shared"]', 'CASCADE_RUN_STATUS_IDLE', 0, 2, 'token=fixture-secret'),
          ('c', '["file://localhost/my%20repo"]', NULL, 1, 3, 'third');"#,
    )
    .unwrap();
    let mut explicit = external(55, "/my repo");
    explicit.conversation_id = Some("b".into());
    runtime.processes.replace(vec![
        explicit,
        external(56, "/my repo/src/.."),
        external(57, "/shared"),
        external(42, ""),
    ]);
    let observed = activity(&paths, &runtime, &service);
    assert_eq!(observed.state, ActivityState::Busy);
    assert_eq!(observed.external.len(), 3);
    assert_eq!(observed.external[0].conversation_id.as_deref(), Some("b"));
    assert_eq!(
        observed.external[0].conversation_title.as_deref(),
        Some("token=[hidden]")
    );
    assert_eq!(observed.external[1].conversation_id.as_deref(), Some("c"));
    assert!(observed.external[2].conversation_id.is_none());
    db.execute_batch("UPDATE conversation_summaries SET status = 'CASCADE_RUN_STATUS_IDLE';")
        .unwrap();
    assert_eq!(
        activity(&paths, &runtime, &service).state,
        ActivityState::Busy
    );
    db.execute_batch("UPDATE conversation_summaries SET not_fully_idle = 0;")
        .unwrap();
    assert_eq!(
        activity(&paths, &runtime, &service).state,
        ActivityState::Idle
    );
    db.execute_batch("ALTER TABLE conversation_summaries DROP COLUMN last_modified_time;")
        .unwrap();
    assert_eq!(
        activity(&paths, &runtime, &service).state,
        ActivityState::Unknown
    );
    runtime.active.set("inactive");
    runtime.processes.borrow_mut().clear();
    assert_eq!(
        activity(&paths, &runtime, &service_state(&runtime)).state,
        ActivityState::NoActiveInstances
    );
}

#[test]
fn wal_read_only_guard_never_creates_missing_sidecars() {
    let (_temp, paths) = fixture();
    drop(activity_db(&paths));
    let path = paths.gemini_dir().join(DB_PATH);
    assert_eq!(&fs::read(&path).unwrap()[18..20], [2, 2]);
    let wal = path.with_file_name("conversation_summaries.db-wal");
    let shm = path.with_file_name("conversation_summaries.db-shm");
    let runtime = MockRuntime::default();
    let state = service_state(&runtime);
    for (keep_wal, keep_shm) in [(false, false), (true, false), (false, true)] {
        if keep_wal {
            File::create(&wal).unwrap();
        }
        if keep_shm {
            File::create(&shm).unwrap();
        }
        assert_eq!(
            activity(&paths, &runtime, &state).state,
            ActivityState::Unknown
        );
        assert_eq!(wal.exists(), keep_wal);
        assert_eq!(shm.exists(), keep_shm);
        if keep_wal {
            fs::remove_file(&wal).unwrap();
        }
        if keep_shm {
            fs::remove_file(&shm).unwrap();
        }
    }
}

#[test]
fn termination_escalates_only_if_original_process_remains() {
    let (_temp, paths) = fixture();
    let _db = activity_db(&paths);
    let original = external(100, "");
    for reused in [false, true] {
        let runtime = MockRuntime {
            replace_after_term: reused,
            ..MockRuntime::default()
        };
        runtime.processes.borrow_mut().push(original.clone());
        terminate_external(&paths, &runtime, std::slice::from_ref(&original)).unwrap();
        if reused {
            assert_eq!(*runtime.signals.borrow(), [(100, false)]);
            assert_eq!(runtime.processes.borrow()[0].start_time, 100);
        } else {
            assert_eq!(*runtime.signals.borrow(), [(100, false), (100, true)]);
        }
    }
}

fn token(refresh: &str) -> AgyOAuthTokenFile {
    parse_cli_token(
        &serde_json::to_vec(&json!({
            "id_token_email": EMAIL,
            "id_token": "header.eyJzdWIiOiIxMjMifQ.signature",
            "token": { "refresh_token": refresh, "access_token": "original-access" }
        }))
        .unwrap(),
    )
    .unwrap()
}

struct SwitchFixture {
    _temp: tempfile::TempDir,
    paths: Paths,
    live: PathBuf,
    original: Vec<u8>,
    outgoing: String,
    target: String,
}

impl SwitchFixture {
    fn new() -> Self {
        let (temp, paths) = fixture();
        let store = AgyStore::new(&paths);
        let _lock = store.lock_clear().unwrap();
        let mut vault = AgyVault::default();
        let outgoing_token = token("outgoing-refresh");
        let outgoing = vault
            .archive_outgoing_slot(SUBJECT, None, outgoing_token.clone())
            .unwrap();
        let target = vault
            .archive_outgoing_slot(SUBJECT, None, token("target-refresh"))
            .unwrap();
        let live = paths.gemini_dir().join(TOKEN_PATH);
        let original = encode_json(&outgoing_token).unwrap();
        atomic_write(&live, &original).unwrap();
        vault.active = Some(ActiveAgyRecord::new(
            vault.slot(&outgoing).unwrap(),
            &outgoing_token,
            &original,
        ));
        store.save(&vault).unwrap();
        Self {
            _temp: temp,
            paths,
            live,
            original,
            outgoing,
            target,
        }
    }

    fn store(&self) -> AgyStore<'_> {
        AgyStore::new(&self.paths)
    }

    fn journal(&self) -> Option<(String, bool)> {
        read_tx_summary(&self.paths.data_dir).unwrap()
    }

    fn switch(&self, runtime: &dyn LinuxRuntime) -> Result<SwitchData, CoreError> {
        switch_with(
            &self.paths,
            &self.target,
            false,
            false,
            runtime,
            &Runner(fake_refresh),
            &UserInfo,
        )
    }

    fn live_refresh(&self) -> String {
        parse_cli_token(&fs::read(&self.live).unwrap())
            .unwrap()
            .token
            .refresh_token
    }
}

#[test]
fn dry_run_checks_preflight_without_refreshing_or_writing_live_state() {
    let f = SwitchFixture::new();
    let runtime = MockRuntime::default();
    let before = encode_json(&f.store().load().unwrap()).unwrap();
    let runner = Runner(|_: &Path| panic!("dry run must not refresh credentials"));
    let error = switch_with(
        &f.paths, &f.target, true, true, &runtime, &runner, &UserInfo,
    )
    .unwrap_err();
    assert_eq!(error.error_info().details.unwrap()["activity"], "unknown");
    let db = activity_db(&f.paths);
    let lock = f.paths.data_dir.join("operation.lock");
    {
        let guard = f.store().lock().unwrap();
        assert!(matches!(
            switch_with(&f.paths, &f.target, false, true, &runtime, &runner, &UserInfo),
            Err(CoreError::PreflightBlocked { .. })
        ));
        drop(guard);
        fs::remove_file(&lock).unwrap();
    }
    let result = switch_with(
        &f.paths, &f.target, false, true, &runtime, &runner, &UserInfo,
    )
    .unwrap();
    assert!(result.dry_run);
    assert!(result
        .actions
        .iter()
        .any(|action| action.contains("Stop the AGY user service")));
    assert!(!result.rollback_available);
    assert!(runtime.controls().is_empty());
    assert!(runtime.signals.borrow().is_empty());
    assert!(f.journal().is_none());
    assert_eq!(fs::read(&f.live).unwrap(), f.original);
    assert_eq!(encode_json(&f.store().load().unwrap()).unwrap(), before);
    assert!(!lock.exists());

    db.execute_batch(
        "INSERT INTO conversation_summaries VALUES ('busy', NULL, 'RUNNING', 0, 0, NULL);",
    )
    .unwrap();
    assert!(matches!(
        switch_with(&f.paths, &f.target, false, true, &runtime, &runner, &UserInfo),
        Err(CoreError::PreflightBlocked { .. })
    ));
    let result = switch_with(
        &f.paths, &f.target, true, true, &runtime, &runner, &UserInfo,
    )
    .unwrap();
    assert!(result.dry_run);
    assert!(runtime.controls().is_empty());
    assert_eq!(fs::read(&f.live).unwrap(), f.original);
}

#[test]
fn busy_switch_with_force_stops_external_processes_and_daemon() {
    let f = SwitchFixture::new();
    let db = activity_db(&f.paths);
    let runtime = MockRuntime::default();
    runtime.processes.borrow_mut().push(external(100, ""));
    db.execute_batch(
        "INSERT INTO conversation_summaries VALUES ('busy', NULL, 'RUNNING', 0, 0, NULL);",
    )
    .unwrap();
    assert!(matches!(
        f.switch(&runtime),
        Err(CoreError::PreflightBlocked { .. })
    ));
    assert!(runtime.controls().is_empty());
    assert!(runtime.signals.borrow().is_empty());
    switch_with(
        &f.paths,
        &f.target,
        true,
        false,
        &runtime,
        &Runner(fake_refresh),
        &UserInfo,
    )
    .unwrap();
    assert_eq!(runtime.controls(), ["stop", "start"]);
    assert_eq!(*runtime.signals.borrow(), [(100, false), (100, true)]);
    assert_eq!(f.live_refresh(), "target-refresh");
}

#[test]
fn switch_reports_the_external_sessions_it_interrupts() {
    let f = SwitchFixture::new();
    let db = activity_db(&f.paths);
    let runtime = MockRuntime::default();
    let mut process = external(100, "/work/repo");
    process.conversation_id = Some("session-1".into());
    runtime.processes.borrow_mut().push(process);
    db.execute_batch(
        "INSERT INTO conversation_summaries VALUES ('session-1', '[\"file:///work/repo\"]', 'RUNNING', 0, 1, 'fix the build');",
    )
    .unwrap();
    let runner = Runner(|_: &Path| panic!("dry run must not refresh credentials"));
    let planned = switch_with(
        &f.paths, &f.target, true, true, &runtime, &runner, &UserInfo,
    )
    .unwrap();
    assert_eq!(
        planned.sessions,
        [SessionSummary {
            provider: AccountProvider::Agy,
            pid: Some(100),
            cwd: Some("/work/repo".into()),
            conversation_id: Some("session-1".into()),
            title: Some("fix the build".into()),
            job_id: None,
            alias: None,
            resume_command: Some("agy --conversation session-1".into()),
            restart_hint: None,
            interrupted: false,
        }]
    );
    let switched = switch_with(
        &f.paths,
        &f.target,
        true,
        false,
        &runtime,
        &Runner(fake_refresh),
        &UserInfo,
    )
    .unwrap();
    assert!(switched.sessions[0].interrupted);
}

#[test]
fn new_external_process_after_verification_blocks_switch_even_with_force() {
    let f = SwitchFixture::new();
    let _db = activity_db(&f.paths);
    let runtime = MockRuntime::default();
    let runner = Runner(|dir: &Path| {
        runtime.processes.borrow_mut().push(external(100, ""));
        fake_refresh(dir)
    });
    let result = switch_with(
        &f.paths, &f.target, true, false, &runtime, &runner, &UserInfo,
    );
    assert!(matches!(result, Err(CoreError::PreflightBlocked { .. })));
    assert!(f.journal().is_none());
    assert!(runtime.controls().is_empty());
    assert!(runtime.signals.borrow().is_empty());
    assert_eq!(f.live_refresh(), "outgoing-refresh");
}

#[test]
fn switch_journals_service_transitions_and_keeps_same_sub_slots_separate() {
    let f = SwitchFixture::new();
    let _db = activity_db(&f.paths);
    let runtime = MockRuntime::default();
    runtime.control.replace(Some(Box::new(|operation| {
        let (phase, marked) = f.journal().unwrap();
        assert!(!marked);
        match operation {
            "stop" => {
                assert_eq!(phase, "stopping");
                assert_eq!(f.live_refresh(), "outgoing-refresh");
                atomic_write(&f.live, &encode_json(&token("stop-rotation"))?)?;
            }
            "start" => {
                assert_eq!(phase, "starting");
                assert_eq!(f.live_refresh(), "target-refresh");
                let record = read_tx(&f.paths.data_dir)?.unwrap();
                let payload = record.payload(&f.store().crypto)?;
                let original = STANDARD
                    .decode(payload.original_token_b64.unwrap())
                    .unwrap();
                assert_eq!(
                    parse_cli_token(&original)?.token.refresh_token,
                    "stop-rotation"
                );
            }
            _ => unreachable!(),
        }
        Ok(())
    })));
    let result = f.switch(&runtime).unwrap();
    assert!(!result.dry_run);
    let vault = f.store().load().unwrap();
    assert_eq!(vault.active.unwrap().credential_id, f.target);
    for (id, refresh) in [
        (&f.outgoing, "stop-rotation"),
        (&f.target, "target-refresh"),
    ] {
        let slot = vault
            .credentials
            .iter()
            .find(|slot| &slot.credential_id == id)
            .unwrap();
        assert_eq!(slot.account_sub, SUBJECT);
        assert_eq!(slot.token_payload.token.refresh_token, refresh);
    }
    assert!(f.journal().is_none());
    assert_eq!(runtime.controls(), ["stop", "start"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&f.live).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn writing_failure_rolls_back_a_partial_write_and_restores_absent_original() {
    let f = SwitchFixture::new();
    let store = f.store();
    let lock = store.lock().unwrap();
    let runtime = MockRuntime::default();
    runtime.active.set("inactive");
    let mut vault = store.load().unwrap();
    let previous_active = vault.active.clone();
    let payload = AgyTransactionPayload {
        was_running: false,
        target_credential_id: f.target.clone(),
        old_file_existed: false,
        original_token_b64: None,
        original_jetski_b64: None,
        original_cred_b64: None,
        original_app_storage_b64: None,
        app_storage_existed: false,
        app_storage_prev_username: None,
        app_storage_prev_gcp_tos: None,
        app_storage_written_username: None,
        app_storage_written_gcp_tos: None,
        previous_active: previous_active.clone(),
        interrupted_pids: vec![],
    };
    let context = SwitchContext {
        store: f.store(),
        runtime: &runtime,
        runner: &Runner(fake_refresh),
        userinfo: &UserInfo,
    };
    context.write_target(&mut vault, &f.live, &payload).unwrap();
    assert_eq!(f.journal(), Some(("writing".into(), false)));
    assert_eq!(f.live_refresh(), "target-refresh");
    assert_eq!(
        store.load().unwrap().active.unwrap().credential_id,
        f.target
    );
    let original = CoreError::CommandFailed("injected writing failure".into());
    let error = rollback_on_error(&store, &runtime, Err(original)).unwrap_err();
    assert_eq!(error.to_string(), "injected writing failure");
    assert!(!f.live.exists());
    assert!(store.load().unwrap().active == previous_active);
    assert!(f.journal().is_none());
    assert!(runtime.controls().is_empty());
    drop(lock);
    assert!(!recover_with(&f.paths, &runtime).unwrap().recovered);
}

#[test]
fn stopping_failure_leaves_exit_time_token_untouched() {
    let f = SwitchFixture::new();
    let _db = activity_db(&f.paths);
    let runtime = MockRuntime::default();
    runtime.control.replace(Some(Box::new(|operation| {
        assert_eq!(f.journal(), Some(("stopping".into(), false)));
        if operation == "stop" {
            atomic_write(&f.live, &encode_json(&token("stop-rotation"))?)?;
            return Err(CoreError::CommandFailed("stop failed".into()));
        }
        Ok(())
    })));
    assert!(matches!(
        f.switch(&runtime),
        Err(CoreError::CommandFailed(_))
    ));
    assert_eq!(f.live_refresh(), "stop-rotation");
    assert_eq!(runtime.controls(), ["stop", "start"]);
    assert!(f.journal().is_none());
}

#[test]
fn start_failure_rolls_back_and_failed_rollback_can_be_retried() {
    for fail_rollback in [false, true] {
        let f = SwitchFixture::new();
        let _db = activity_db(&f.paths);
        let starts = Cell::new(0);
        let runtime = MockRuntime::default();
        runtime.control.replace(Some(Box::new(|operation| {
            if operation == "start" {
                assert_eq!(f.journal(), Some(("starting".into(), false)));
                let count = starts.get() + 1;
                starts.set(count);
                if count == 1 || fail_rollback {
                    return Err(CoreError::CommandFailed("start failed".into()));
                }
            }
            Ok(())
        })));
        let result = f.switch(&runtime);
        assert_eq!(runtime.controls(), ["stop", "start", "stop", "start"]);
        assert_eq!(fs::read(&f.live).unwrap(), f.original);
        assert_eq!(
            f.store().load().unwrap().active.unwrap().credential_id,
            f.outgoing
        );
        if fail_rollback {
            assert!(matches!(result, Err(CoreError::RecoveryRequired(_))));
            assert_eq!(f.journal(), Some(("starting".into(), true)));
            assert!(matches!(
                f.switch(&runtime),
                Err(CoreError::RecoveryRequired(_))
            ));
            assert!(matches!(
                service_with(&f.paths, ServiceAction::Start, None, &runtime),
                Err(CoreError::RecoveryRequired(_))
            ));
            runtime.control.replace(None);
            assert!(recover_with(&f.paths, &runtime).unwrap().recovered);
        } else {
            assert!(matches!(result, Err(CoreError::CommandFailed(_))));
        }
        assert!(f.journal().is_none());
        assert_eq!(runtime.active.get(), "active");
    }
}

#[test]
fn service_status_controls_and_logs_use_user_systemd() {
    let (_temp, paths) = fixture();
    let _db = activity_db(&paths);
    let runtime = MockRuntime::default();
    let (_, health) = health_with(&runtime);
    assert_eq!(
        health,
        Some(ServiceHealth {
            name: SERVICE.into(),
            running: true
        })
    );
    let result = service_with(&paths, ServiceAction::Status, None, &runtime).unwrap();
    assert!(result.service.running);
    assert_eq!(result.version.as_deref(), Some("agy 1.0"));
    let details = result.details.unwrap();
    assert_eq!(details["systemd"]["main_pid"], 42);
    assert_eq!(details["activity"], "idle");
    assert_eq!(details["external_process_count"], 0);
    assert_eq!(details["linger_enabled"], false);
    for (action, expected) in [
        (ServiceAction::Stop, false),
        (ServiceAction::Start, true),
        (ServiceAction::Restart, true),
    ] {
        let result = service_with(&paths, action, None, &runtime).unwrap();
        assert_eq!(result.service.running, expected);
    }
    assert_eq!(runtime.controls(), ["stop", "start", "restart"]);
    for (lines, count) in [(None, "200"), (Some(0), "1"), (Some(9999), "1000")] {
        let result = service_with(&paths, ServiceAction::Logs, lines, &runtime).unwrap();
        assert_eq!(result.logs, ["token=[hidden]", "daemon message"]);
        assert_eq!(runtime.commands.borrow().last().unwrap()[5], count);
    }
}

#[test]
fn linger_probe_reads_loginctl_and_falls_back_to_systemd_markers() {
    let (temp, _) = fixture();
    let systemd = temp.path().join("systemd");
    let markers = temp.path().join("linger");
    let runtime = MockRuntime::default();
    let probe = || probe_linger_for(&runtime, "fixture-user", &systemd, &markers);

    for (output, expected) in [
        (Some("yes\n"), Some(true)),
        (Some("Linger=yes"), Some(true)),
        (Some("no"), Some(false)),
        (Some(" Linger=no\n"), Some(false)),
        (Some("unexpected"), None),
        (Some("  "), None),
        (None, None),
    ] {
        runtime.linger_output.set(output);
        assert_eq!(probe(), expected, "loginctl output {output:?}");
    }

    fs::create_dir(&systemd).unwrap();
    fs::create_dir(&markers).unwrap();
    for output in [None, Some("")] {
        runtime.linger_output.set(output);
        assert_eq!(probe(), Some(false));
    }
    fs::write(markers.join("fixture-user"), "").unwrap();
    for output in [None, Some("")] {
        runtime.linger_output.set(output);
        assert_eq!(probe(), Some(true));
    }
    runtime.linger_output.set(Some("no"));
    assert_eq!(probe(), Some(false));
    assert_eq!(
        probe_linger_for(&runtime, "../systemd", &systemd, &markers),
        None
    );
}

#[test]
fn enable_linger_reports_success_only_after_verification() {
    let (_temp, paths) = fixture();
    let runtime = MockRuntime::default();
    let data = service_with(&paths, ServiceAction::EnableLinger, None, &runtime).unwrap();
    assert_eq!(data.action, ServiceAction::EnableLinger);
    assert!(data.service.running);
    let details = data.details.unwrap();
    assert_eq!(details["linger_enabled"], true);
    assert_eq!(details["systemd"]["main_pid"], 42);
    let commands = runtime.commands.borrow();
    let loginctl = commands
        .iter()
        .filter(|args| args[0] == "loginctl")
        .collect::<Vec<_>>();
    assert_eq!(loginctl.len(), 2);
    assert_eq!(loginctl[0], &["loginctl", "enable-linger", "fixture-user"]);
    assert_eq!(&loginctl[1][1..2], &["show-user"]);
}

#[test]
fn enable_linger_reports_command_and_verification_failures() {
    let (_temp, paths) = fixture();
    for (exit, linger, message) in [
        (Some(1), Some("yes"), "permission denied"),
        (None, Some("yes"), "Could not enable linger"),
        (Some(0), Some("no"), "linger could not be verified"),
        (Some(0), Some("unexpected"), "linger could not be verified"),
    ] {
        let runtime = MockRuntime {
            enable_linger_exit: exit,
            linger_after_enable: linger,
            ..Default::default()
        };
        let error = service_with(&paths, ServiceAction::EnableLinger, None, &runtime).unwrap_err();
        assert!(matches!(error, CoreError::CommandFailed(_)));
        assert!(error.to_string().contains(message), "{error}");
        assert_eq!(
            runtime
                .commands
                .borrow()
                .iter()
                .any(|args| args[0] == "loginctl" && args[1] == "show-user"),
            exit == Some(0)
        );
    }
}

#[test]
fn service_control_checks_for_lingering_daemon_and_redacts_failures() {
    let (_temp, paths) = fixture();
    let runtime = MockRuntime::default();
    runtime.processes.borrow_mut().push(ProcProcess {
        daemon: true,
        ..external(43, "")
    });
    let error = service_with(&paths, ServiceAction::Stop, None, &runtime)
        .unwrap_err()
        .to_string();
    assert_eq!(runtime.clock.get(), 1500);
    assert!(error.contains("daemon message"));
    assert!(error.contains("token=[hidden]"));
    assert!(!error.contains("fixture-secret"));
    for load in ["masked", "not-found"] {
        runtime.load.set(load);
        let error = service_with(&paths, ServiceAction::Start, None, &runtime).unwrap_err();
        assert!(error.to_string().contains("masked or not configured"));
    }
    assert_eq!(runtime.controls(), ["stop"]);
}

#[test]
fn upgrade_blocks_busy_or_external_instances_and_rechecks_after_update() {
    let (_temp, paths) = fixture();
    let db = activity_db(&paths);
    let runtime = MockRuntime {
        on_update: Some(Box::new(|| {
            db.execute_batch("UPDATE conversation_summaries SET status = 'RUNNING';")
                .unwrap();
        })),
        ..MockRuntime::default()
    };
    db.execute_batch(
        "INSERT INTO conversation_summaries VALUES ('busy', NULL, 'RUNNING', 0, 0, NULL);",
    )
    .unwrap();
    let upgrade = || service_with(&paths, ServiceAction::Upgrade, None, &runtime);
    assert!(matches!(upgrade(), Err(CoreError::PreflightBlocked { .. })));
    db.execute_batch("UPDATE conversation_summaries SET status = '';")
        .unwrap();
    runtime.processes.borrow_mut().push(external(55, ""));
    assert!(matches!(upgrade(), Err(CoreError::PreflightBlocked { .. })));
    assert!(runtime
        .commands
        .borrow()
        .iter()
        .all(|args| args[0] != "agy"));
    runtime.processes.borrow_mut().clear();
    let error = upgrade().unwrap_err();
    assert!(matches!(error, CoreError::PreflightBlocked { .. }));
    assert!(error.to_string().contains("AGY updated to agy 2.0"));
    assert!(runtime.controls().is_empty());
}

#[test]
fn upgrade_verifies_version_and_restarts_only_a_running_daemon() {
    let (_temp, paths) = fixture();
    let _db = activity_db(&paths);
    for active in ["active", "inactive"] {
        let runtime = MockRuntime::default();
        runtime.active.set(active);
        let result = service_with(&paths, ServiceAction::Upgrade, None, &runtime).unwrap();
        assert_eq!(result.version.as_deref(), Some("agy 2.0"));
        assert_eq!(result.details.unwrap()["previous_version"], "agy 1.0");
        assert_eq!(result.service.running, active == "active");
        if active == "active" {
            assert_eq!(runtime.controls(), ["restart"]);
        } else {
            assert!(runtime.controls().is_empty());
        }
    }
    for abort in [UpdateAbort::Interactive, UpdateAbort::Timeout] {
        let runtime = MockRuntime {
            update_abort: Some(abort),
            ..MockRuntime::default()
        };
        let error = service_with(&paths, ServiceAction::Upgrade, None, &runtime).unwrap_err();
        assert!(error.to_string().contains("token=[hidden]"));
        assert!(runtime.controls().is_empty());
    }
}

#[test]
fn update_tail_detects_unterminated_prompt_across_chunks_and_bounds_output() {
    let mut tail = UpdateTail::default();
    for _ in 0..220 {
        assert!(tail.read(0, b"Checking for updates... done\n"));
    }
    assert!(tail.read(1, b"Pass"));
    assert!(!tail.read(1, b"word: "));
    let lines = tail.finish();
    assert_eq!(lines.len(), 200);
    assert_eq!(lines.last().unwrap(), "Password: ");
    for prompt in [
        "[sudo]",
        "Polkit authentication",
        "Proceed? [y/N]",
        "(yes/no)",
        "Press Enter",
    ] {
        assert!(interactive_prompt(prompt));
    }
    assert!(!interactive_prompt("No update available"));
}

const APP_STORAGE: &str = r#"{"agy.onboarding.lastLoginUsername":"old@example.test","agy.onboarding.lastLoginIsGcpTos":"false","telemetry":{"enabled":true},"lastWorkspace":"/tmp/work"}"#;

fn business_token(refresh: &str) -> AgyOAuthTokenFile {
    parse_cli_token(
        &serde_json::to_vec(&json!({
            "auth_method": "business",
            "id_token_email": EMAIL,
            "id_token": "header.eyJzdWIiOiIxMjMifQ.signature",
            "project_id": "gcp-project-1",
            "location": "us-central1",
            "user_tier": "standard",
            "token": { "refresh_token": refresh, "access_token": "original-access" }
        }))
        .unwrap(),
    )
    .unwrap()
}

impl SwitchFixture {
    fn with_app_storage(&mut self, contents: &[u8]) -> PathBuf {
        let path = self._temp.path().join("Antigravity/app_storage.json");
        atomic_write(&path, contents).unwrap();
        self.paths = self.paths.clone().with_agy_app_storage(Some(path.clone()));
        path
    }

    fn use_business_target(&self) {
        let store = self.store();
        let mut vault = store.load().unwrap();
        vault
            .update_token(&self.target, business_token("target-refresh"))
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
fn switch_updates_agy_app_storage_for_business_credentials() {
    let mut f = SwitchFixture::new();
    let _db = activity_db(&f.paths);
    let path = f.with_app_storage(APP_STORAGE.as_bytes());
    f.use_business_target();
    f.switch(&MockRuntime::default()).unwrap();
    let state = app_storage_state(&path);
    assert_eq!(state["agy.onboarding.lastLoginUsername"], EMAIL);
    assert_eq!(state["agy.onboarding.lastLoginIsGcpTos"], "true");
    assert_eq!(state["telemetry"], json!({"enabled": true}));
    assert_eq!(state["lastWorkspace"], "/tmp/work");
    // The live credential keeps its business metadata through the switch.
    let live = parse_cli_token(&fs::read(&f.live).unwrap()).unwrap();
    assert!(live.is_business());
    assert_eq!(live.project_id.as_deref(), Some("gcp-project-1"));
}

#[test]
fn failed_start_restores_the_app_storage_onboarding_keys() {
    let mut f = SwitchFixture::new();
    let _db = activity_db(&f.paths);
    let path = f.with_app_storage(APP_STORAGE.as_bytes());
    f.use_business_target();
    let starts = Cell::new(0);
    let runtime = MockRuntime::default();
    runtime.control.replace(Some(Box::new(|operation| {
        if operation == "start" {
            let count = starts.get() + 1;
            starts.set(count);
            if count == 1 {
                return Err(CoreError::CommandFailed("start failed".into()));
            }
        }
        Ok(())
    })));
    let error = f.switch(&runtime).unwrap_err();
    assert!(matches!(error, CoreError::CommandFailed(_)));
    assert_eq!(app_storage_state(&path), app_storage_fixture());
    assert_eq!(fs::read(&f.live).unwrap(), f.original);
    assert!(f.journal().is_none());
}

#[test]
fn start_failure_keeps_unrelated_settings_changed_while_the_switch_is_pending() {
    let mut f = SwitchFixture::new();
    let _db = activity_db(&f.paths);
    let path = f.with_app_storage(APP_STORAGE.as_bytes());
    f.use_business_target();
    let starts = Cell::new(0);
    let runtime = MockRuntime::default();
    let pending = path.clone();
    runtime.control.replace(Some(Box::new(move |operation| {
        if operation == "start" {
            let count = starts.get() + 1;
            starts.set(count);
            if count == 1 {
                // AGY or the user changes unrelated settings while the switch runs.
                let mut state: serde_json::Map<String, serde_json::Value> =
                    serde_json::from_slice(&fs::read(&pending)?).unwrap();
                state.insert("lastWorkspace".into(), json!("/tmp/other"));
                state.insert("theme".into(), json!("light"));
                atomic_write(&pending, &encode_json(&state)?)?;
                return Err(CoreError::CommandFailed("start failed".into()));
            }
        }
        Ok(())
    })));
    assert!(matches!(
        f.switch(&runtime),
        Err(CoreError::CommandFailed(_))
    ));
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
    let mut f = SwitchFixture::new();
    let _db = activity_db(&f.paths);
    let path = f.with_app_storage(br#"{"telemetry":{"enabled":true}}"#);
    f.use_business_target();
    let starts = Cell::new(0);
    let runtime = MockRuntime::default();
    runtime.control.replace(Some(Box::new(|operation| {
        if operation == "start" {
            let count = starts.get() + 1;
            starts.set(count);
            if count == 1 {
                return Err(CoreError::CommandFailed("start failed".into()));
            }
        }
        Ok(())
    })));
    assert!(f.switch(&runtime).is_err());
    assert_eq!(
        app_storage_state(&path),
        json!({"telemetry": {"enabled": true}})
    );
}

#[test]
fn switch_refuses_corrupt_app_storage_before_stopping_services() {
    let mut f = SwitchFixture::new();
    let _db = activity_db(&f.paths);
    let path = f.with_app_storage(b"not json");
    let runtime = MockRuntime::default();
    let error = f.switch(&runtime).unwrap_err();
    assert!(matches!(error, CoreError::InvalidConfig(_)), "{error}");
    assert_eq!(fs::read(&path).unwrap(), b"not json");
    assert_eq!(fs::read(&f.live).unwrap(), f.original);
    assert!(runtime.controls().is_empty());
    assert!(f.journal().is_none());
}

#[test]
fn mobile_confirmation_rechecks_the_active_credential_under_the_switch_lock() {
    let f = SwitchFixture::new();
    let _db = activity_db(&f.paths);
    let vault = f.store().load().unwrap();
    let expected = crate::agy::Confirmation::new(vault.slot(&f.target).unwrap(), Some(&f.original));
    let runtime = MockRuntime::default();
    let runner = Runner(|_: &Path| panic!("stale confirmation must not rotate a credential"));
    let run = |dry_run| {
        switch_with_options(
            &f.paths,
            &f.target,
            SwitchOptions {
                dry_run,
                force_stop_external: false,
                expected: Some(&expected),
            },
            &runtime,
            &runner,
            &UserInfo,
        )
    };
    assert!(run(true).unwrap().dry_run);
    let late = encode_json(&token("another-login")).unwrap();
    atomic_write(&f.live, &late).unwrap();
    let error = run(false).unwrap_err();
    assert!(error.to_string().contains("credentials changed"));
    assert_eq!(fs::read(&f.live).unwrap(), late);
    assert!(runtime.controls().is_empty() && runtime.signals.borrow().is_empty());
    assert!(f.journal().is_none());
}
