use std::cell::{Cell, RefCell};

use rusqlite::Connection;

use super::*;
use crate::agy::{
    read_tx_summary,
    slots::{
        unix_layout::{read_isolated, write_isolated},
        AgyOAuthTokenFile,
    },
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
    adc: Cell<bool>,
    reviewed_digest: Cell<[u8; 32]>,
    reviewed_signal_denied: Cell<bool>,
    clear_daemon_on_stop: bool,
    confirmed_signals: RefCell<Vec<(u32, u64, bool)>>,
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
            version: Cell::new("1.5.27"),
            logs: "token=fixture-secret\ndaemon message",
            linger_output: Cell::new(Some("no")),
            linger_after_enable: Some("yes"),
            enable_linger_exit: Some(0),
            control: RefCell::default(),
            on_update: None,
            update_abort: None,
            replace_after_term: false,
            adc: Cell::new(false),
            reviewed_digest: Cell::new([7; 32]),
            reviewed_signal_denied: Cell::new(false),
            clear_daemon_on_stop: false,
            confirmed_signals: RefCell::new(Vec::new()),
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
                if *operation == "stop" && self.clear_daemon_on_stop {
                    self.processes.borrow_mut().retain(|p| !p.daemon);
                }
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

    fn reviewed_executable(&self) -> Result<ReviewedExecutable, CoreError> {
        Ok(ReviewedExecutable {
            path: PathBuf::from("agy"),
            digest: self.reviewed_digest.get(),
            device: 10,
            inode: 20,
        })
    }
    fn reviewed_proc_entries(
        &self,
        image: &ReviewedExecutable,
    ) -> Result<Vec<ProcProcess>, CoreError> {
        if self.reviewed_executable()? != *image {
            return Err(reviewed_changed());
        }
        self.list_proc_entries()
    }
    fn signal_confirmed(
        &self,
        process: &ProcProcess,
        force: bool,
        image: &ReviewedExecutable,
    ) -> Result<(), CoreError> {
        if self.reviewed_executable()? != *image {
            return Err(reviewed_changed());
        }
        if self.reviewed_signal_denied.get() {
            return Err(reviewed_changed());
        }
        let mut current = self.processes.borrow_mut();
        if current
            .iter()
            .any(|p| same_process(p, process) && !p.daemon)
        {
            self.confirmed_signals
                .borrow_mut()
                .push((process.pid, process.start_time, force));
            if force {
                current.retain(|p| !same_process(p, process));
            }
        } else if current.iter().any(|p| p.pid == process.pid) {
            return Err(reviewed_changed());
        }
        Ok(())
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
    fn adc_mode_present(&self) -> bool {
        self.adc.get()
    }
}

struct Runner<F>(F);

impl<F: Fn(&Path) -> Result<(), CoreError>> AgyCliRunner for Runner<F> {
    #[cfg(windows)]
    fn simulate_unix_layout(&self) -> bool {
        true
    }
    fn refresh(&self, dir: &Path) -> Result<(), CoreError> {
        (self.0)(dir)
    }

    #[cfg(unix)]
    fn login(&self, _: &Path, _: bool) -> Result<(), CoreError> {
        panic!("switch should never run login")
    }
}

struct UnifiedRunner<F>(F);
impl<F: Fn(&Path) -> Result<(), CoreError>> AgyCliRunner for UnifiedRunner<F> {
    fn unix_refresh_layout(&self, paths: &Paths) -> Result<(UnixLayout, bool), CoreError> {
        Ok((self.unix_layout(paths)?, true))
    }
    fn unix_layout(&self, paths: &Paths) -> Result<UnixLayout, CoreError> {
        super::super::slots::unix_layout::choose_layout(&paths.gemini_dir(), "1.6.4")
    }
    #[cfg(windows)]
    fn simulate_unix_layout(&self) -> bool {
        true
    }
    fn refresh(&self, dir: &Path) -> Result<(), CoreError> {
        (self.0)(dir)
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
    let layout = Sources::read(dir)?
        .layout
        .expect("fixture staged native layout");
    let mut token = read_isolated(dir, Some(layout))?.unwrap();
    assert!(token.token.access_token.is_empty());
    token.token.access_token = "verified-access".into();
    write_isolated(dir, layout, &token)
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

#[test]
fn reviewed_linux_recovery_clears_only_the_reviewed_fence_generation() {
    let (_temp, paths) = fixture();
    let live = paths.gemini_dir().join(UnixLayout::Unified.cli());
    atomic_write(&live, b"fixture-credential-unparsed").unwrap();
    let store = AgyStore::new(&paths);
    let prepare = || {
        let _operation = store.lock().unwrap();
        let native = native_lease(&paths, SharedNativeScope::Linux, true).unwrap();
        native.mark_pending().unwrap();
        crate::app::recovery_inspect::review_binding_for_native(
            &paths.data_dir,
            AccountProvider::Agy,
            &native,
        )
        .unwrap()
    };
    let runtime = MockRuntime::default();
    let first = prepare();
    let initial = recover_with_impl(&paths, &runtime, Some(&first)).unwrap();
    assert!(!initial.recovered && initial.status == "clean");
    assert!(initial.message.contains("coordination record"));
    assert!(native_lease(&paths, SharedNativeScope::Linux, true)
        .unwrap()
        .require_clear()
        .is_ok());

    let second = prepare();
    assert_ne!(first, second);
    assert!(recover_with_impl(&paths, &runtime, Some(&first)).is_err());
    assert!(native_lease(&paths, SharedNativeScope::Linux, true)
        .unwrap()
        .has_pending()
        .unwrap());
    assert!(runtime.commands.borrow().is_empty());
    assert!(runtime.signals.borrow().is_empty());
    assert_eq!(fs::read(&live).unwrap(), b"fixture-credential-unparsed");

    assert!(
        !recover_with_impl(&paths, &runtime, Some(&second))
            .unwrap()
            .recovered
    );
    assert!(native_lease(&paths, SharedNativeScope::Linux, true)
        .unwrap()
        .require_clear()
        .is_ok());
    assert!(runtime.commands.borrow().is_empty());
    assert!(runtime.signals.borrow().is_empty());
    assert_eq!(fs::read(&live).unwrap(), b"fixture-credential-unparsed");
    assert!(!super::super::has_pending_tx(&paths.data_dir).unwrap());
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
    fake_proc(
        root,
        50,
        'S',
        "agy",
        "/bin/agy\0remote-control\0serve\0",
        "",
    );
    fake_proc(
        root,
        51,
        'S',
        "agy",
        "/bin/agy\0remote-control\0status\0",
        "",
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
            (46, false, 99),
            (50, true, 99),
            (51, false, 99)
        ]
    );
    assert_eq!(scan[2].conversation_id.as_deref(), Some("one"));
    assert_eq!(scan[3].conversation_id.as_deref(), Some("two"));
}

#[test]
fn independent_proc_inventory_never_reports_partial_live_metadata_as_idle() {
    let (temp, _) = fixture();
    let root = temp.path();
    let uid = 4242;
    fake_proc(root, 71, 'S', "agy", "/bin/agy\0", "0::/user.slice");
    let path = root.join("71");
    // Actual effective UID, not directory owner or real UID.
    fs::write(path.join("status"), "Uid:\t9\t4242\t9\t9\n").unwrap();
    let state = ServiceState::not_configured(true, "not-found");
    let check = || scan_proc_dir_checked(root, uid, &[], 0);
    let (rows, _) = health_from_processes(&state, check());
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].pids, vec![71]);
    assert!(rows[0].running && !rows[1].running);

    // A still-present live same-UID PID with missing metadata is not idle.
    for field in ["stat", "cgroup", "cmdline", "comm"] {
        let file = path.join(field);
        let saved = fs::read(&file).unwrap();
        fs::remove_file(&file).unwrap();
        assert!(
            check().is_err(),
            "missing {field} must invalidate process inventory"
        );
        assert!(health_from_processes(&state, check()).0.is_empty());
        // Deterministically unreadable on all test platforms, including root,
        // without relying on the OS honoring a synthetic permission mode.
        fs::create_dir(&file).unwrap();
        assert!(
            check().is_err(),
            "unreadable {field} must invalidate process inventory"
        );
        assert!(health_from_processes(&state, check()).0.is_empty());
        fs::remove_dir(&file).unwrap();
        fs::write(&file, saved).unwrap();
    }
}

#[test]
fn independent_proc_inventory_distinguishes_exits_zombies_other_uid_and_non_agy() {
    let (temp, _) = fixture();
    let root = temp.path();
    let uid = 4242;
    fake_proc(root, 81, 'Z', "agy", "", "");
    let zombie = root.join("81");
    fs::write(zombie.join("status"), "Uid:\t9\t4242\t9\t9\n").unwrap();
    fs::remove_file(zombie.join("cgroup")).unwrap();
    fs::remove_file(zombie.join("cmdline")).unwrap();
    assert!(observe_proc_checked(&zombie, 81, uid, &[], 0)
        .unwrap()
        .is_none());
    assert!(observe_proc_checked(&root.join("82"), 82, uid, &[], 0)
        .unwrap()
        .is_none());

    // A real, distinct effective UID must not turn our provider unknown.
    fake_proc(root, 83, 'S', "agy", "", "");
    let other = root.join("83");
    fs::write(other.join("status"), "Uid:\t4242\t9\t9\t9\n").unwrap();
    fs::remove_file(other.join("stat")).unwrap();

    // The existing explicit Python-manager exclusion is supported on any test OS.
    fake_proc(
        root,
        84,
        'S',
        "python3",
        "/bin/python3\0backend.py\0",
        "0::/",
    );
    fs::write(root.join("84/status"), "Uid:\t9\t4242\t9\t9\n").unwrap();
    #[cfg(unix)]
    {
        fake_proc(root, 85, 'S', "sleep", "/bin/sleep\0", "0::/");
        let ordinary = root.join("85");
        fs::write(ordinary.join("status"), "Uid:\t9\t4242\t9\t9\n").unwrap();
        std::os::unix::fs::symlink("/bin/sleep", ordinary.join("exe")).unwrap();
    }
    let state = ServiceState::not_configured(true, "not-found");
    let rows = health_from_processes(&state, scan_proc_dir_checked(root, uid, &[], 0)).0;
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| !row.running && row.pids.is_empty()));

    fake_proc(
        root,
        86,
        'S',
        "agy",
        "/bin/agy\0remote-control\0start\0",
        "0::/",
    );
    fs::write(root.join("86/status"), "Uid:\t9\t4242\t9\t9\n").unwrap();
    let rows = health_from_processes(&state, scan_proc_dir_checked(root, uid, &[], 0)).0;
    assert_eq!(rows.len(), 2);
    assert!(!rows[0].running);
    assert_eq!(rows[1].pids, vec![86]);
}

#[test]
fn independent_proc_inventory_does_not_exclude_conflicting_agy_writer() {
    let (temp, _) = fixture();
    let root = temp.path();
    fake_proc(root, 91, 'S', "agy", "/bin/python3\0backend.py\0", "0::/");
    fs::write(root.join("91/status"), "Uid:\t9\t4242\t9\t9\n").unwrap();
    let state = ServiceState::not_configured(true, "not-found");
    let observed = scan_proc_dir_checked(root, 4242, &[], 0);
    assert!(observed.is_err());
    assert!(health_from_processes(&state, observed).0.is_empty());
    assert!(scan_proc_dir(root, None, &[], 0).unwrap().is_empty()); // old manual behavior unchanged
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
            "auth_method":"consumer",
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
    layout: UnixLayout,
    live: PathBuf,
    original: Vec<u8>,
    outgoing: String,
    target: String,
}

impl SwitchFixture {
    fn new() -> Self {
        Self::with_layout(UnixLayout::Legacy)
    }
    fn with_layout(layout: UnixLayout) -> Self {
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
        let live = paths.gemini_dir().join(layout.cli());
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
            layout,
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
        if self.layout == UnixLayout::Unified {
            switch_with(
                &self.paths,
                &self.target,
                false,
                false,
                runtime,
                &UnifiedRunner(fake_refresh),
                &UserInfo,
            )
        } else {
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
    }

    fn live_refresh(&self) -> String {
        parse_cli_token(&fs::read(&self.live).unwrap())
            .unwrap()
            .token
            .refresh_token
    }
}

fn reviewed_request(f: &SwitchFixture, force: bool) -> acct_protocol::AgySwitchIntentRequest {
    let vault = f.store().load().unwrap();
    let (account, slot) = vault.resolve_switch_target(&f.target).unwrap();
    acct_protocol::AgySwitchIntentRequest {
        target_alias: slot.alias(account).to_owned(),
        credential_id: slot.credential_id.clone(),
        force_stop_external: force,
        reload_desktop_servers: false,
        apply_saved: false,
    }
}

#[test]
fn reviewed_linux_prepare_is_read_only_and_commit_accepts_verified_same_route_rotation() {
    let f = SwitchFixture::with_layout(UnixLayout::Unified);
    let runtime = MockRuntime::default();
    runtime.active.set("inactive");
    runtime.version.set("1.6.4");
    let calls = Cell::new(0);
    let runner = UnifiedRunner(|dir: &Path| {
        calls.set(calls.get() + 1);
        let mut token = read_isolated(dir, Some(UnixLayout::Unified))?.unwrap();
        token.token.access_token = "verified-access".into();
        token.token.refresh_token = "target-rotated".into();
        write_isolated(dir, UnixLayout::Unified, &token)
    });
    let request = reviewed_request(&f, false);
    let mut prepared = AgyIntentCheck::test_prepare(&request);
    let original = f.store().raw_version().unwrap();
    let preview = switch_reviewed_with(
        &f.paths,
        &mut prepared,
        &runtime,
        &runner,
        &UserInfo,
        Path::new("agy"),
    )
    .unwrap();
    assert!(preview.dry_run);
    assert_eq!(calls.get(), 0);
    assert_eq!(f.store().raw_version().unwrap(), original);
    assert_eq!(fs::read(&f.live).unwrap(), f.original);
    assert!(runtime.controls().is_empty() && runtime.signals.borrow().is_empty());
    assert!(runtime.confirmed_signals.borrow().is_empty());
    assert!(f.journal().is_none());
    let mut committed = prepared.into_test_commit();
    let result = switch_reviewed_with(
        &f.paths,
        &mut committed,
        &runtime,
        &runner,
        &UserInfo,
        Path::new("agy"),
    )
    .unwrap();
    assert!(!result.dry_run && result.target_alias == request.target_alias);
    assert!(calls.get() > 0);
    assert_eq!(f.live_refresh(), "target-rotated");
    assert_eq!(
        f.store().load().unwrap().active.unwrap().credential_id,
        f.target
    );
    assert!(runtime.controls().is_empty() && f.journal().is_none());
    assert!(native_lease(&f.paths, SharedNativeScope::Linux, true)
        .unwrap()
        .require_clear()
        .is_ok());
}

#[test]
fn modern_legacy_reviewed_switch_accepts_native_alternate_and_only_changes_owned_cli_settings() {
    use crate::agy::slots::CredentialHealth;

    // A real known-layout synthetic refresh/userinfo must establish the durable
    // proof before an alternate-layout response can authorize this switch.
    let verify_known_layout = |f: &SwitchFixture| {
        let store = f.store();
        let _lock = store.lock_clear().unwrap();
        let mut vault = store.load().unwrap();
        let identity = store
            .verify_slot(
                &mut vault,
                &f.target,
                &UnifiedRunner(fake_refresh),
                &UserInfo,
            )
            .unwrap();
        assert_eq!(identity.sub, SUBJECT);
        let saved = store.load().unwrap();
        let slot = saved.slot(&f.target).unwrap();
        assert!(slot.health == CredentialHealth::Valid && slot.last_verified_at > 0);
    };
    for (app_bytes, prior_proof) in [
        (b"opaque old APP storage".as_slice(), false),
        (b"opaque old APP storage".as_slice(), true),
        (
            br#"{"telemetry":{"enabled":true},"agy.onboarding.lastLoginUsername":"unchanged"}"#
                .as_slice(),
            true,
        ),
    ] {
        let mut f = SwitchFixture::with_layout(UnixLayout::Legacy);
        let target = {
            let store = f.store();
            let mut vault = store.load().unwrap();
            let mut target = business_token("business-target-refresh");
            target.license_type = Some("payg".into());
            let id = vault.archive_outgoing_slot(SUBJECT, None, target).unwrap();
            store.save(&vault).unwrap();
            id
        };
        f.target = target;
        let app = f.with_app_storage(app_bytes);
        let settings = f.paths.gemini_dir().join("antigravity-cli/settings.json");
        atomic_write(&settings,&encode_json(&json!({"gcp":{"project":"old","location":"global","other":7},"unrelated":{"keep":true}})).unwrap()).unwrap();
        let runtime = MockRuntime::default();
        runtime.version.set("1.6.4");
        runtime.active.set("inactive");
        let calls = Cell::new(0);
        let runner = UnifiedRunner(|dir: &Path| {
            calls.set(calls.get() + 1);
            let layout = Sources::read(dir)?.layout.unwrap();
            let mut token = read_isolated(dir, Some(layout))?.unwrap();
            token.token.access_token = "verified-access".into();
            // This synthetic provider writes one alternate native file and
            // removes the staged original; no other layout remains.
            remove_file(&dir.join(layout.cli()))?;
            let actual = if layout == UnixLayout::Legacy {
                UnixLayout::Unified
            } else {
                UnixLayout::Legacy
            };
            write_isolated(dir, actual, &token)
        });
        if prior_proof {
            verify_known_layout(&f);
        }
        let request = reviewed_request(&f, false);
        let mut prepared = AgyIntentCheck::test_prepare(&request);
        let initial = fs::read(&settings).unwrap();
        assert!(
            switch_reviewed_with(
                &f.paths,
                &mut prepared,
                &runtime,
                &runner,
                &UserInfo,
                Path::new("agy")
            )
            .unwrap()
            .dry_run
        );
        assert_eq!(calls.get(), 0);
        assert_eq!(fs::read(&settings).unwrap(), initial);
        let mut commit = prepared.into_test_commit();
        let result = switch_reviewed_with(
            &f.paths,
            &mut commit,
            &runtime,
            &runner,
            &UserInfo,
            Path::new("agy"),
        );
        assert!(calls.get() > 0);
        if !prior_proof {
            let error = result.unwrap_err();
            assert!(matches!(error, CoreError::RecoveryRequired(_)));
            assert!(error
                .to_string()
                .contains("previously verified authorization"));
            assert_eq!(fs::read(&settings).unwrap(), initial);
            assert_eq!(fs::read(&app).unwrap(), app_bytes);
            assert_eq!(fs::read(&f.live).unwrap(), f.original);
            assert!(runtime.controls().is_empty() && f.journal().is_none());
            let store = f.store();
            let vault = store.load().unwrap();
            let slot = vault.slot(&f.target).unwrap();
            assert!(slot.health == CredentialHealth::Unverified && slot.last_verified_at == 0);
            assert!(store.acquire_grant(&slot.token_payload).is_err());
            continue;
        }
        result.unwrap();
        assert_eq!(fs::read(&app).unwrap(), app_bytes);
        let observed: serde_json::Value =
            serde_json::from_slice(&fs::read(&settings).unwrap()).unwrap();
        assert_eq!(
            observed,
            json!({"gcp":{"project":"gcp-project-1","location":"us-central1","other":7},"unrelated":{"keep":true}})
        );
        assert_eq!(f.live_refresh(), "business-target-refresh");
        assert!(!f
            .paths
            .gemini_dir()
            .join(UnixLayout::Unified.cli())
            .exists());
        assert!(runtime.controls().is_empty() && f.journal().is_none());
        // Now switch from the *actual* GCP credential back to the consumer
        // in the same verified legacy-file 1.6.4 install.
        f.target = f.outgoing.clone();
        verify_known_layout(&f);
        let request = reviewed_request(&f, false);
        let mut prep = AgyIntentCheck::test_prepare(&request);
        switch_reviewed_with(
            &f.paths,
            &mut prep,
            &runtime,
            &runner,
            &UserInfo,
            Path::new("agy"),
        )
        .unwrap();
        let mut commit = prep.into_test_commit();
        switch_reviewed_with(
            &f.paths,
            &mut commit,
            &runtime,
            &runner,
            &UserInfo,
            Path::new("agy"),
        )
        .unwrap();
        let observed: serde_json::Value =
            serde_json::from_slice(&fs::read(&settings).unwrap()).unwrap();
        assert_eq!(
            observed,
            json!({"gcp":{"other":7},"unrelated":{"keep":true}})
        );
        assert_eq!(f.live_refresh(), "outgoing-refresh");
        assert_eq!(fs::read(&app).unwrap(), app_bytes);
        assert!(runtime.controls().is_empty() && f.journal().is_none());
    }
}
#[test]
fn modern_legacy_failed_start_restores_only_owned_cli_settings_and_preserves_old_app() {
    let mut f = SwitchFixture::with_layout(UnixLayout::Legacy);
    let _db = activity_db(&f.paths);
    let app = f.with_app_storage(b"opaque-not-a-desktop-settings-object");
    let settings = f.paths.gemini_dir().join("antigravity-cli/settings.json");
    atomic_write(
        &settings,
        &encode_json(
            &json!({"gcp":{"project":"old-project","location":"global","other":9},"unrelated":1}),
        )
        .unwrap(),
    )
    .unwrap();
    let runtime = MockRuntime::default();
    runtime.version.set("1.6.4");
    let calls = Cell::new(0);
    let settings_path = settings.clone();
    let data = f.paths.data_dir.clone();
    runtime.control.replace(Some(Box::new(move |operation| {
        let record = read_tx(&data)?.unwrap();
        assert_eq!(record.platform, "linux-settings-v1-legacy");
        // Exact platform allowlist used by the previous deployed reader.
        let old_accepts = record.version == 1
            && matches!(
                record.platform.as_str(),
                "linux"
                    | "linux-unified"
                    | "windows"
                    | "windows-unified-file"
                    | "windows-unified-keyring"
                    | "windows-unified-file-repair"
                    | "windows-unified-keyring-guarded"
                    | "windows-unified-file-guarded"
            );
        assert!(
            !old_accepts,
            "the old journal reader must refuse this billing transaction"
        );
        assert!(super::super::read_tx_summary(&data)?.is_some());
        if operation == "start" {
            let n = calls.get();
            calls.set(n + 1);
            if n == 0 {
                // Failed native start still touched an unrelated key in-place.
                let mut state: serde_json::Value =
                    serde_json::from_slice(&fs::read(&settings_path)?).unwrap();
                state["unrelated"] = json!(2);
                fs::write(&settings_path, encode_json(&state)?)?;
                return Err(CoreError::CommandFailed("synthetic failed start".into()));
            }
        }
        Ok(())
    })));
    let runner = UnifiedRunner(fake_refresh);
    let result = switch_with(
        &f.paths,
        &reviewed_request(&f, false).target_alias,
        false,
        false,
        &runtime,
        &runner,
        &UserInfo,
    );
    assert!(result.is_err());
    assert!(
        runtime.controls().contains(&"start".to_owned()),
        "{:?}",
        result.err().unwrap()
    );
    assert_eq!(f.live_refresh(), "outgoing-refresh");
    assert_eq!(
        fs::read(&app).unwrap(),
        b"opaque-not-a-desktop-settings-object"
    );
    let actual: serde_json::Value = serde_json::from_slice(&fs::read(&settings).unwrap()).unwrap();
    assert_eq!(
        actual,
        json!({"gcp":{"project":"old-project","location":"global","other":9},"unrelated":2})
    );
    assert!(f.journal().is_none());
}
#[test]
fn modern_consumer_residual_region_blocks_selection_and_preserves_post_start_uncertainty() {
    for layout in [UnixLayout::Legacy, UnixLayout::Unified] {
        for case in ["live", "target", "readback"] {
            let f = SwitchFixture::with_layout(layout);
            let _db = activity_db(&f.paths);
            let runtime = MockRuntime::default();
            runtime.version.set("1.6.4");
            let calls = Cell::new(0);
            let runner = UnifiedRunner(|dir: &Path| {
                calls.set(calls.get() + 1);
                fake_refresh(dir)
            });
            match case {
                "live" => {
                    let mut token = parse_cli_token(&fs::read(&f.live).unwrap()).unwrap();
                    token.extra.insert("region".into(), json!("global"));
                    atomic_write(&f.live, &encode_json(&token).unwrap()).unwrap();
                }
                "target" => {
                    let store = f.store();
                    let mut vault = store.load().unwrap();
                    vault
                        .credentials
                        .iter_mut()
                        .find(|s| s.credential_id == f.target)
                        .unwrap()
                        .token_payload
                        .location = Some("global".into());
                    store.save(&vault).unwrap();
                }
                _ => {
                    let live = f.live.clone();
                    runtime.control.replace(Some(Box::new(move |operation| {
                        if operation == "start" {
                            let mut t = parse_cli_token(&fs::read(&live)?)?;
                            t.extra.insert("region".into(), json!("global"));
                            atomic_write(&live, &encode_json(&t)?)?;
                        }
                        Ok(())
                    })));
                }
            }
            let before = fs::read(&f.live).unwrap();
            let result = switch_with(
                &f.paths,
                &reviewed_request(&f, false).target_alias,
                false,
                false,
                &runtime,
                &runner,
                &UserInfo,
            );
            assert!(result.is_err(), "{case}");
            if case == "readback" {
                assert!(runtime.controls().contains(&"start".to_owned()));
                assert!(f.journal().is_some());
                assert_eq!(
                    parse_cli_token(&fs::read(&f.live).unwrap())
                        .unwrap()
                        .effective_location(),
                    Some("global")
                );
            } else {
                assert_eq!(calls.get(), 0);
                assert!(runtime.controls().is_empty());
                assert_eq!(fs::read(&f.live).unwrap(), before);
            }
        }
    }
}
#[test]
fn reviewed_modern_settings_generation_change_refuses_before_native_refresh() {
    let f = SwitchFixture::with_layout(UnixLayout::Unified);
    let settings = f.paths.gemini_dir().join("antigravity-cli/settings.json");
    atomic_write(&settings, b"{\"unrelated\":1}").unwrap();
    let runtime = MockRuntime::default();
    runtime.version.set("1.6.4");
    runtime.active.set("inactive");
    let calls = Cell::new(0);
    let runner = UnifiedRunner(|dir: &Path| {
        calls.set(calls.get() + 1);
        fake_refresh(dir)
    });
    let req = reviewed_request(&f, false);
    let mut prepared = AgyIntentCheck::test_prepare(&req);
    switch_reviewed_with(
        &f.paths,
        &mut prepared,
        &runtime,
        &runner,
        &UserInfo,
        Path::new("agy"),
    )
    .unwrap();
    atomic_write(&settings, b"{\"unrelated\":2}").unwrap();
    let mut commit = prepared.into_test_commit();
    assert!(switch_reviewed_with(
        &f.paths,
        &mut commit,
        &runtime,
        &runner,
        &UserInfo,
        Path::new("agy")
    )
    .is_err());
    assert_eq!(calls.get(), 0);
    assert!(runtime.controls().is_empty() && f.journal().is_none());
    assert_eq!(fs::read(&settings).unwrap(), b"{\"unrelated\":2}");
}
#[test]
fn reviewed_linux_rejects_identity_image_and_owned_app_key_drift_before_refresh() {
    for change in ["binary", "version", "raw", "saved", "app"] {
        let mut f = if change == "app" {
            SwitchFixture::new()
        } else {
            SwitchFixture::with_layout(UnixLayout::Unified)
        };
        let runtime = MockRuntime::default();
        runtime.active.set("inactive");
        if f.layout == UnixLayout::Unified {
            runtime.version.set("1.6.4");
        }
        let calls = Cell::new(0);
        let refresh = |dir: &Path| {
            calls.set(calls.get() + 1);
            fake_refresh(dir)
        };
        let legacy = Runner(refresh);
        let unified = UnifiedRunner(refresh);
        let runner: &dyn AgyCliRunner = if f.layout == UnixLayout::Legacy {
            &legacy
        } else {
            &unified
        };
        if change == "app" {
            f.with_app_storage(br#"{"agy.onboarding.lastLoginUsername":"fixture-before"}"#);
        }
        let request = reviewed_request(&f, false);
        let mut check = AgyIntentCheck::test_prepare(&request);
        switch_reviewed_with(
            &f.paths,
            &mut check,
            &runtime,
            runner,
            &UserInfo,
            Path::new("agy"),
        )
        .unwrap();
        match change {
            "binary" => runtime.reviewed_digest.set([8; 32]),
            "version" => runtime.version.set("1.6.3"),
            "raw" => {
                let mut bytes = f.original.clone();
                bytes.push(b'\n');
                atomic_write(&f.live, &bytes).unwrap();
            }
            "saved" => {
                let store = f.store();
                let _lock = store.lock().unwrap();
                let mut vault = store.load().unwrap();
                let slot = vault
                    .credentials
                    .iter_mut()
                    .find(|s| s.credential_id == f.target)
                    .unwrap();
                slot.token_payload.token.access_token = "fixture-new-access-same-refresh".into();
                store.save(&vault).unwrap();
            }
            "app" => {
                let path = f.paths.agy_app_storage_path().unwrap();
                atomic_write(
                    &path,
                    br#"{"agy.onboarding.lastLoginUsername":"fixture-after"}"#,
                )
                .unwrap();
            }
            _ => unreachable!(),
        }
        let live = fs::read(&f.live).unwrap();
        let mut commit = check.into_test_commit();
        assert!(
            switch_reviewed_with(
                &f.paths,
                &mut commit,
                &runtime,
                runner,
                &UserInfo,
                Path::new("agy")
            )
            .is_err(),
            "{change}"
        );
        assert_eq!(calls.get(), 0, "{change}");
        assert_eq!(fs::read(&f.live).unwrap(), live);
        assert!(runtime.controls().is_empty() && runtime.confirmed_signals.borrow().is_empty());
        assert!(f.journal().is_none());
    }
}

#[test]
fn reviewed_linux_new_turn_or_pid_generation_never_dispatches_force_stop() {
    for change in ["pid", "new-turn"] {
        let f = SwitchFixture::with_layout(UnixLayout::Unified);
        let runtime = MockRuntime::default();
        runtime.active.set("inactive");
        runtime.version.set("1.6.4");
        runtime.processes.borrow_mut().push(ProcProcess {
            conversation_id: Some("fixture-turn".into()),
            ..external(100, "")
        });
        let db = activity_db(&f.paths);
        db.execute(
            "INSERT INTO conversation_summaries VALUES('fixture-turn','[]','BUSY',1,10,'fixture')",
            [],
        )
        .unwrap();
        let calls = Cell::new(0);
        let runner = UnifiedRunner(|dir: &Path| {
            calls.set(calls.get() + 1);
            if change == "new-turn" {
                db.execute("UPDATE conversation_summaries SET last_modified_time=11 WHERE conversation_id='fixture-turn'",[]).unwrap();
            }
            fake_refresh(dir)
        });
        let request = reviewed_request(&f, true);
        let mut check = AgyIntentCheck::test_prepare(&request);
        switch_reviewed_with(
            &f.paths,
            &mut check,
            &runtime,
            &runner,
            &UserInfo,
            Path::new("agy"),
        )
        .unwrap();
        if change == "pid" {
            runtime.processes.borrow_mut()[0].start_time += 1;
        }
        let mut commit = check.into_test_commit();
        assert!(
            switch_reviewed_with(
                &f.paths,
                &mut commit,
                &runtime,
                &runner,
                &UserInfo,
                Path::new("agy")
            )
            .is_err(),
            "{change}"
        );
        assert_eq!(calls.get(), usize::from(change == "new-turn"));
        assert_eq!(fs::read(&f.live).unwrap(), f.original);
        assert!(runtime.controls().is_empty() && runtime.signals.borrow().is_empty());
        assert!(runtime.confirmed_signals.borrow().is_empty());
        assert!(f.journal().is_none());
    }
}

#[cfg(unix)]
#[test]
fn reviewed_external_process_must_match_actual_executable_object() {
    use std::os::unix::fs::{symlink, MetadataExt};
    let (dir, _) = fixture();
    let root = dir.path();
    let proc_root = root.join("proc");
    fs::create_dir(&proc_root).unwrap();
    let approved = root.join("approved");
    let other = root.join("other");
    fs::create_dir(&approved).unwrap();
    fs::create_dir(&other).unwrap();
    let executable = approved.join("agy");
    let unrelated = other.join("agy"); // same basename, different file object
    fs::write(&executable, b"fixture-agy").unwrap();
    fs::write(&unrelated, b"fixture-unrelated").unwrap();
    let meta = fs::metadata(&executable).unwrap();
    let image = ReviewedExecutable {
        path: executable.clone(),
        digest: Sha256::digest(b"fixture-agy").into(),
        device: meta.dev(),
        inode: meta.ino(),
    };
    fake_proc(&proc_root, 100, 'S', "agy", "/bin/agy\0", "0::/");
    let pid = proc_root.join("100");
    fs::write(pid.join("status"), "Uid:\t9\t4242\t9\t9\n").unwrap();
    let link = pid.join("exe");
    symlink(&unrelated, &link).unwrap();
    let processes = scan_proc_dir_checked(&proc_root, 4242, &[], 0).unwrap();
    assert_eq!(processes.len(), 1); // C2 observes potential writer
    assert!(require_reviewed_external_images(&proc_root, &processes, &image).is_err());
    fs::remove_file(&link).unwrap();
    symlink(&executable, &link).unwrap();
    assert!(require_reviewed_external_images(&proc_root, &processes, &image).is_ok());
    // Same generation, but an exec into another object no longer authorizes a stop.
    fs::remove_file(&link).unwrap();
    symlink(&unrelated, &link).unwrap();
    assert!(!exact_reviewed_image(&pid, &image).unwrap());
    assert!(require_reviewed_external_images(&proc_root, &processes, &image).is_err());
}
#[test]
fn reviewed_linux_force_uses_only_bound_process_handle_path() {
    for denied in [false, true] {
        let f = SwitchFixture::with_layout(UnixLayout::Unified);
        let runtime = MockRuntime::default();
        runtime.active.set("inactive");
        runtime.version.set("1.6.4");
        let original = ProcProcess {
            conversation_id: Some("fixture-turn".into()),
            ..external(100, "")
        };
        runtime.processes.borrow_mut().push(original.clone());
        let db = activity_db(&f.paths);
        db.execute(
            "INSERT INTO conversation_summaries VALUES('fixture-turn','[]','BUSY',1,10,'fixture')",
            [],
        )
        .unwrap();
        let runner = UnifiedRunner(fake_refresh);
        let request = reviewed_request(&f, true);
        let mut check = AgyIntentCheck::test_prepare(&request);
        switch_reviewed_with(
            &f.paths,
            &mut check,
            &runtime,
            &runner,
            &UserInfo,
            Path::new("agy"),
        )
        .unwrap();
        let mut commit = check.into_test_commit();
        runtime.reviewed_signal_denied.set(denied);
        let result = switch_reviewed_with(
            &f.paths,
            &mut commit,
            &runtime,
            &runner,
            &UserInfo,
            Path::new("agy"),
        );
        assert!(runtime.signals.borrow().is_empty()); // never the legacy raw PID API
        if denied {
            assert!(result.is_err());
            assert!(runtime.confirmed_signals.borrow().is_empty());
            assert_eq!(fs::read(&f.live).unwrap(), f.original);
        } else {
            assert!(result.is_ok());
            assert_eq!(
                *runtime.confirmed_signals.borrow(),
                [
                    (original.pid, original.start_time, false),
                    (original.pid, original.start_time, true)
                ]
            );
            assert_eq!(f.live_refresh(), "target-refresh");
        }
    }
}

#[test]
fn reviewed_legacy_switch_preserves_third_login_or_disappearance_after_stop() {
    for removed in [false, true] {
        let f = SwitchFixture::new();
        let third = token("third-already-saved");
        let third_raw = encode_json(&third).unwrap();
        {
            let store = f.store();
            let _lock = store.lock().unwrap();
            let mut vault = store.load().unwrap();
            vault.archive_outgoing_slot(SUBJECT, None, third).unwrap();
            store.save(&vault).unwrap();
        }
        let runtime = MockRuntime {
            clear_daemon_on_stop: true,
            ..Default::default()
        };
        runtime.processes.borrow_mut().push(ProcProcess {
            pid: 42,
            start_time: 99,
            daemon: true,
            cwd: PathBuf::new(),
            conversation_id: None,
            conversation_title: None,
        });
        let db = activity_db(&f.paths);
        db.execute("INSERT INTO conversation_summaries VALUES('fixture-idle','[]','CASCADE_RUN_STATUS_IDLE',0,10,'fixture')",[]).unwrap();
        let request = reviewed_request(&f, false);
        let runner = Runner(fake_refresh);
        let mut check = AgyIntentCheck::test_prepare(&request);
        switch_reviewed_with(
            &f.paths,
            &mut check,
            &runtime,
            &runner,
            &UserInfo,
            Path::new("agy"),
        )
        .unwrap();
        runtime.control.replace(Some(Box::new(|operation| {
            if operation == "stop" {
                if removed {
                    fs::remove_file(&f.live)?;
                } else {
                    atomic_write(&f.live, &third_raw)?;
                }
            }
            Ok(())
        })));
        let mut commit = check.into_test_commit();
        assert!(switch_reviewed_with(
            &f.paths,
            &mut commit,
            &runtime,
            &runner,
            &UserInfo,
            Path::new("agy")
        )
        .is_err());
        assert_eq!(runtime.controls(), ["stop"]);
        if removed {
            assert!(!f.live.exists());
        } else {
            assert_eq!(fs::read(&f.live).unwrap(), third_raw);
        }
        assert_eq!(f.journal(), Some(("stopping".into(), true)));
        assert_ne!(
            f.store().load().unwrap().active.unwrap().credential_id,
            f.target
        );
        assert!(native_lease(&f.paths, SharedNativeScope::Linux, true)
            .unwrap()
            .has_pending()
            .unwrap());

        // Reviewing/trying the old recovery does not authorize a restart over
        // this still-unresolved changed native source.
        assert!(recover_with(&f.paths, &runtime).is_err());
        assert_eq!(runtime.controls(), ["stop"]);
        if removed {
            assert!(!f.live.exists());
        } else {
            assert_eq!(fs::read(&f.live).unwrap(), third_raw);
        }
        assert_eq!(f.journal(), Some(("stopping".into(), true)));
    }
}

#[test]
fn linux_native_switch_service_and_recovery_share_actual_resources_across_data_dirs() {
    for layout in [UnixLayout::Legacy, UnixLayout::Unified] {
        let f = SwitchFixture::with_layout(layout);
        let _db = activity_db(&f.paths);
        let mut alternate = f.paths.clone();
        alternate.data_dir = f._temp.path().join("alternate-data");
        AgyStore::new(&alternate)
            .save(&f.store().load().unwrap())
            .unwrap();
        let runtime = MockRuntime::default();
        if layout == UnixLayout::Unified {
            runtime.version.set("1.6.4");
        }
        let legacy = Runner(fake_refresh);
        let unified = UnifiedRunner(fake_refresh);
        let runner: &dyn AgyCliRunner = if layout == UnixLayout::Unified {
            &unified
        } else {
            &legacy
        };
        let switch_other = |dry_run| {
            switch_with(
                &alternate, &f.target, false, dry_run, &runtime, runner, &UserInfo,
            )
        };
        let lease = native_lease(&f.paths, SharedNativeScope::Linux, true).unwrap();
        assert!(matches!(
            switch_other(true),
            Err(CoreError::PreflightBlocked { .. })
        ));
        assert!(matches!(
            switch_other(false),
            Err(CoreError::PreflightBlocked { .. })
        ));
        assert!(service_with(&alternate, ServiceAction::Stop, None, &runtime).is_err());
        assert!(recover_with(&alternate, &runtime).is_err());
        assert!(runtime.commands.borrow().is_empty());
        assert!(runtime.controls().is_empty());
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
            service_with(&alternate, ServiceAction::Stop, None, &runtime),
            Err(CoreError::RecoveryRequired(_))
        ));
        assert!(matches!(
            recover_with(&alternate, &runtime),
            Err(CoreError::RecoveryRequired(_))
        ));
        let changed_scope = f
            .paths
            .clone()
            .with_agy_app_storage(Some(f._temp.path().join("different-app-storage.json")));
        assert!(matches!(
            recover_with(&changed_scope, &runtime),
            Err(CoreError::RecoveryRequired(_))
        ));
        assert!(f.switch(&runtime).is_err());
        assert!(runtime.commands.borrow().is_empty());
        assert_eq!(fs::read(&f.live).unwrap(), f.original);
        let recovered = recover_with(&f.paths, &runtime).unwrap();
        assert!(recovered.message.contains("coordination record"));
        assert!(runtime.commands.borrow().is_empty());
        assert!(switch_other(true).unwrap().dry_run);
        switch_other(false).unwrap();
        assert_eq!(f.live_refresh(), "target-refresh");
        assert!(!super::super::has_pending_tx(&alternate.data_dir).unwrap());
        assert!(native_lease(&f.paths, SharedNativeScope::Linux, true)
            .unwrap()
            .require_clear()
            .is_ok());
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
fn unified_cli_only_same_user_switch_and_exact_rollback_preserve_marker_and_app_storage() {
    for fail_start in [false, true] {
        let mut f = SwitchFixture::with_layout(UnixLayout::Unified);
        let _db = activity_db(&f.paths);
        let app = f.with_app_storage(b"unrelated native app storage bytes");
        let session = f
            .live
            .with_file_name("antigravity-oauth-token-unified-session");
        let scope = f
            .paths
            .gemini_dir()
            .parent()
            .unwrap()
            .join(".config/antigravity/credential-user-scope");
        atomic_write(&session, b"synthetic session marker").unwrap();
        atomic_write(&scope, b"synthetic user scope marker").unwrap();
        let starts = Cell::new(0);
        let runtime = MockRuntime::default();
        runtime.version.set("1.6.4");
        runtime.control.replace(Some(Box::new(|operation| {
            let record = read_tx(&f.paths.data_dir)?.unwrap();
            assert_eq!(record.platform, "linux-settings-v1-unified");
            if operation == "start" {
                let count = starts.get() + 1;
                starts.set(count);
                if count == 1 {
                    assert_eq!(f.live_refresh(), "target-refresh");
                    let payload = record.payload(&f.store().crypto)?;
                    assert_eq!(
                        STANDARD
                            .decode(payload.original_token_b64.unwrap())
                            .unwrap(),
                        f.original
                    );
                    if fail_start {
                        return Err(CoreError::CommandFailed(
                            "synthetic service start failed".into(),
                        ));
                    }
                }
            }
            Ok(())
        })));
        let result = f.switch(&runtime);
        assert_eq!(result.is_ok(), !fail_start);
        if fail_start {
            assert_eq!(fs::read(&f.live).unwrap(), f.original);
            assert_eq!(
                f.store().load().unwrap().active.unwrap().credential_id,
                f.outgoing
            );
        } else {
            assert_eq!(f.live_refresh(), "target-refresh");
            assert_eq!(
                f.store().load().unwrap().active.unwrap().credential_id,
                f.target
            );
        }
        assert_eq!(
            fs::read(app).unwrap(),
            b"unrelated native app storage bytes"
        );
        assert_eq!(fs::read(session).unwrap(), b"synthetic session marker");
        assert_eq!(fs::read(scope).unwrap(), b"synthetic user scope marker");
        for layout in [UnixLayout::Legacy, UnixLayout::Unified] {
            assert!(!f.paths.gemini_dir().join(layout.desktop()).exists());
        }
        assert!(!f.paths.gemini_dir().join(UnixLayout::Legacy.cli()).exists());
        assert!(f.journal().is_none());
    }
}

#[test]
fn unified_layout_conflicts_and_running_remote_control_routes_refuse_before_refresh_or_stop() {
    for scenario in [
        "desktop",
        "mixed",
        "absent",
        "wrong-version",
        "unknown-version",
        "running-gcp",
        "standalone-rc-gcp",
        "identity-conflict",
        "running-unknown-route",
        "adc",
    ] {
        let mut f = SwitchFixture::with_layout(UnixLayout::Unified);
        let _db = activity_db(&f.paths);
        let runtime = MockRuntime::default();
        runtime.version.set("1.6.4");
        match scenario {
            "desktop" => atomic_write(
                &f.paths.gemini_dir().join(UnixLayout::Unified.desktop()),
                &f.original,
            )
            .unwrap(),
            "mixed" => atomic_write(
                &f.paths.gemini_dir().join(UnixLayout::Legacy.cli()),
                &f.original,
            )
            .unwrap(),
            "absent" => fs::remove_file(&f.live).unwrap(),
            "wrong-version" => runtime.version.set("1.5.27"),
            "unknown-version" => runtime.version.set("1.6.3"),
            "running-gcp" => f.use_business_target(),
            "standalone-rc-gcp" => {
                f.use_business_target();
                runtime.active.set("inactive");
                runtime.processes.borrow_mut().push(ProcProcess {
                    daemon: true,
                    ..external(222, "")
                });
            }
            "identity-conflict" => {
                let mut source = token("outgoing-refresh");
                source.id_token = Some("header.eyJzdWIiOiI5OTkifQ.signature".into());
                atomic_write(&f.live, &encode_json(&source).unwrap()).unwrap();
            }
            "running-unknown-route" => {
                let store = f.store();
                let mut vault = store.load().unwrap();
                let slot = vault
                    .credentials
                    .iter_mut()
                    .find(|slot| slot.credential_id == f.target)
                    .unwrap();
                slot.token_payload.auth_method = None;
                store.save(&vault).unwrap();
            }
            "adc" => runtime.adc.set(true),
            _ => unreachable!(),
        }
        let before = fs::read(&f.live).ok();
        let runner =
            UnifiedRunner(|_: &Path| panic!("blocked preflight must not refresh the credential"));
        let result = switch_with(
            &f.paths,
            &f.target,
            scenario == "standalone-rc-gcp",
            false,
            &runtime,
            &runner,
            &UserInfo,
        );
        assert!(result.is_err(), "scenario {scenario}");
        assert!(
            runtime.controls().is_empty() && runtime.signals.borrow().is_empty(),
            "scenario {scenario}"
        );
        assert!(f.journal().is_none(), "scenario {scenario}");
        assert_eq!(fs::read(&f.live).ok(), before, "scenario {scenario}");
        if scenario != "mixed" {
            assert!(!f.paths.gemini_dir().join(UnixLayout::Legacy.cli()).exists());
        }
    }
}

#[test]
fn unified_gcp_switch_when_remote_control_is_stopped_does_not_touch_native_app_settings() {
    let mut f = SwitchFixture::with_layout(UnixLayout::Unified);
    f.use_business_target();
    let app = f.with_app_storage(b"synthetic opaque app storage");
    let runtime = MockRuntime::default();
    runtime.version.set("1.6.4");
    runtime.active.set("inactive");
    f.switch(&runtime).unwrap();
    let live = parse_cli_token(&fs::read(&f.live).unwrap()).unwrap();
    assert!(live.is_business());
    assert_eq!(live.project_id.as_deref(), Some("gcp-project-1"));
    assert_eq!(fs::read(app).unwrap(), b"synthetic opaque app storage");
    assert!(runtime.controls().is_empty());
    assert!(f.journal().is_none());
}

#[test]
fn unified_source_rotation_cannot_change_the_known_billing_subtype_or_wif() {
    use super::super::slots::AuthMethod;
    let mut before = token("synthetic-payg-grant");
    before.auth_method = Some(AuthMethod::Gcp);
    before.project_id = Some("synthetic-project".into());
    before.location = Some("us".into());
    before.license_type = Some("payg".into());
    before.wif_provider = Some("synthetic-wif-a".into());
    let raw = encode_json(&before).unwrap();
    let mut after = before.clone();
    after.token.refresh_token = "synthetic-rotated-grant".into();
    after.location = Some("US".into());
    let vault = AgyVault::default();
    assert!(require_same_unified_source(&vault, &raw, &encode_json(&after).unwrap()).is_ok());
    for changed in [
        "license",
        "wif",
        "missing-license",
        "missing-region",
        "missing-wif",
    ] {
        let mut candidate = after.clone();
        match changed {
            "license" => candidate.license_type = Some("enterprise".into()),
            "wif" => candidate.wif_provider = Some("synthetic-wif-b".into()),
            "missing-license" => candidate.license_type = None,
            "missing-region" => candidate.location = None,
            "missing-wif" => candidate.wif_provider = None,
            _ => unreachable!(),
        }
        assert!(
            require_same_unified_source(&vault, &raw, &encode_json(&candidate).unwrap()).is_err(),
            "{changed}"
        );
        if matches!(changed, "license" | "wif") {
            candidate.token.refresh_token = before.token.refresh_token.clone();
            assert!(route_evidence_conflicts(&before, &candidate), "{changed}");
            assert!(
                require_same_unified_source(&vault, &raw, &encode_json(&candidate).unwrap())
                    .is_err(),
                "{changed}"
            );
        }
    }
}

#[test]
fn unified_outgoing_rotation_failure_preserves_pending_and_never_restarts_the_old_grant() {
    let f = SwitchFixture::with_layout(UnixLayout::Unified);
    let _db = activity_db(&f.paths);
    let store = f.store();
    // The current native grant is not yet stored, so archiving it requires an
    // isolated verification after stopping the service.
    let mut vault = store.load().unwrap();
    vault.credentials.retain(|s| s.credential_id != f.outgoing);
    vault.active = None;
    store.save(&vault).unwrap();
    let original_hash = refresh_hash(&parse_cli_token(&f.original).unwrap());
    let runtime = MockRuntime::default();
    runtime.version.set("1.6.4");
    let runner = UnifiedRunner(|dir: &Path| {
        let mut token = read_isolated(dir, Some(UnixLayout::Unified))?.unwrap();
        if token.token.refresh_token == "outgoing-refresh" {
            token.token.refresh_token = "synthetic-pending-outgoing".into();
            token.token.access_token = "verified-access".into();
            write_isolated(dir, UnixLayout::Unified, &token)?;
            return Err(CoreError::CommandFailed(
                "synthetic interrupted refresh".into(),
            ));
        }
        fake_refresh(dir)
    });
    assert!(matches!(
        switch_with(&f.paths, &f.target, false, false, &runtime, &runner, &UserInfo),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert_eq!(fs::read(&f.live).unwrap(), f.original);
    let after = store.load().unwrap();
    assert_eq!(
        after.pending_refresh[&original_hash].token.refresh_token,
        "synthetic-pending-outgoing"
    );
    assert_eq!(after.credentials.len(), 1);
    assert!(f.journal().is_some_and(|(_, marked)| marked));
    assert_eq!(runtime.controls(), ["stop"]);
    assert!(recover_with(&f.paths, &runtime).is_err());
    assert_eq!(runtime.controls(), ["stop"]);
    assert!(f.journal().is_some());
    // A fresh native login for the exact original subject and route can be
    // confirmed independently before explicitly recovering the service.
    let fresh = token("synthetic-native-relogin");
    atomic_write(&f.live, &encode_json(&fresh).unwrap()).unwrap();
    assert!(recover_with(&f.paths, &runtime).unwrap().recovered);
    assert_eq!(f.live_refresh(), "synthetic-native-relogin");
    assert_eq!(runtime.controls(), ["stop", "start"]);
    assert!(f.journal().is_none());
}

#[test]
fn unified_foreign_source_drift_during_stopping_or_failed_start_retains_journal_without_overwriting(
) {
    for phase in ["stop", "start"] {
        let f = SwitchFixture::with_layout(UnixLayout::Unified);
        let _db = activity_db(&f.paths);
        let mut foreign = token("synthetic-foreign-refresh");
        foreign.id_token_email = "another@example.test".into();
        foreign.id_token = None;
        let bytes = encode_json(&foreign).unwrap();
        let runtime = MockRuntime::default();
        runtime.version.set("1.6.4");
        runtime.control.replace(Some(Box::new(|operation| {
            if operation == phase {
                atomic_write(&f.live, &bytes)?;
                if phase == "start" {
                    return Err(CoreError::CommandFailed(
                        "synthetic start failure after foreign login".into(),
                    ));
                }
            }
            Ok(())
        })));
        assert!(matches!(
            f.switch(&runtime),
            Err(CoreError::RecoveryRequired(_))
        ));
        assert_eq!(fs::read(&f.live).unwrap(), bytes);
        assert!(f.journal().is_some_and(|(_, marked)| marked));
        assert!(!f.paths.gemini_dir().join(UnixLayout::Legacy.cli()).exists());
        assert_eq!(
            runtime.controls(),
            if phase == "stop" {
                vec!["stop"]
            } else {
                vec!["stop", "start"]
            }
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
        settings_route: None,
        previous_active: previous_active.clone(),
        interrupted_pids: vec![],
    };
    let context = SwitchContext {
        store: f.store(),
        layout: UnixLayout::Legacy,
        strict_billing: false,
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
fn historical_modern_journal_without_settings_ownership_cannot_recover_different_billing_route() {
    let mut f = SwitchFixture::with_layout(UnixLayout::Unified);
    f.use_business_target();
    let store = f.store();
    let runtime = MockRuntime::default();
    runtime.version.set("1.6.4");
    runtime.active.set("inactive");
    let binding = {
        let _operation = store.lock().unwrap();
        let native = native_lease(&f.paths, SharedNativeScope::Linux, true).unwrap();
        native.mark_pending().unwrap();
        let mut vault = store.load().unwrap();
        let payload = AgyTransactionPayload {
            was_running: false,
            target_credential_id: f.target.clone(),
            old_file_existed: true,
            original_token_b64: Some(STANDARD.encode(&f.original)),
            original_jetski_b64: None,
            original_cred_b64: None,
            original_app_storage_b64: None,
            app_storage_existed: false,
            app_storage_prev_username: None,
            app_storage_prev_gcp_tos: None,
            app_storage_written_username: None,
            app_storage_written_gcp_tos: None,
            settings_route: None,
            previous_active: vault.active.clone(),
            interrupted_pids: vec![77],
        };
        let context = SwitchContext {
            store: f.store(),
            layout: UnixLayout::Unified,
            strict_billing: true,
            runtime: &runtime,
            runner: &Runner(fake_refresh),
            userinfo: &UserInfo,
        };
        context.write_target(&mut vault, &f.live, &payload).unwrap();
        crate::app::recovery_inspect::review_binding_for_native(
            &f.paths.data_dir,
            AccountProvider::Agy,
            &native,
        )
        .unwrap()
    };
    let live = fs::read(&f.live).unwrap();
    assert!(recover_with_impl(&f.paths, &runtime, Some(&binding)).is_err());
    assert_eq!(fs::read(&f.live).unwrap(), live);
    assert!(runtime.controls().is_empty() && runtime.signals.borrow().is_empty());
    let record = read_tx(&f.paths.data_dir).unwrap().unwrap();
    assert!(record.recovery_required);
    assert_eq!(
        record.payload(&store.crypto).unwrap().interrupted_pids,
        vec![77]
    );
}
#[test]
fn reviewed_linux_journal_recovery_preserves_real_interrupted_process_receipt() {
    let f = SwitchFixture::with_layout(UnixLayout::Unified);
    let store = f.store();
    let runtime = MockRuntime::default();
    runtime.version.set("1.6.4");
    runtime.active.set("inactive");
    let original_active = store.load().unwrap().active;
    let interrupted = vec![101u32, 202u32];

    // Reproduce the actual Writing phase using only fixture files and
    // the existing journaled writer. Both provider locks cover the pending
    // fence and snapshot when the review binding is constructed.
    let binding = {
        let _operation = store.lock().unwrap();
        let native = native_lease(&f.paths, SharedNativeScope::Linux, true).unwrap();
        native.mark_pending().unwrap();
        let mut vault = store.load().unwrap();
        let payload = AgyTransactionPayload {
            was_running: true,
            target_credential_id: f.target.clone(),
            old_file_existed: true,
            original_token_b64: Some(STANDARD.encode(&f.original)),
            original_jetski_b64: None,
            original_cred_b64: None,
            original_app_storage_b64: None,
            app_storage_existed: false,
            app_storage_prev_username: None,
            app_storage_prev_gcp_tos: None,
            app_storage_written_username: None,
            app_storage_written_gcp_tos: None,
            settings_route: None,
            previous_active: original_active.clone(),
            interrupted_pids: interrupted.clone(),
        };
        // No native runner/refresh or service is invoked by write_target.
        let context = SwitchContext {
            store: f.store(),
            layout: UnixLayout::Unified,
            strict_billing: false,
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
        crate::app::recovery_inspect::review_binding_for_native(
            &f.paths.data_dir,
            AccountProvider::Agy,
            &native,
        )
        .unwrap()
    };
    assert!(runtime.commands.borrow().is_empty());
    let result = recover_with_impl(&f.paths, &runtime, Some(&binding)).unwrap();
    assert!(result.recovered);
    assert_eq!(result.status, "recovered");
    assert_eq!(
        result.details,
        Some(json!({ "interrupted_pids": interrupted }))
    );
    let receipt = acct_protocol::RecoveryApplyReceipt {
        review_binding: binding.clone(),
        result,
    };
    assert!(acct_protocol::valid_recovery_apply_receipt(
        &receipt,
        AccountProvider::Agy,
        &binding,
    ));
    assert_eq!(f.live_refresh(), "outgoing-refresh");
    assert_eq!(fs::read(&f.live).unwrap(), f.original);
    assert!(store.load().unwrap().active == original_active);
    assert_eq!(runtime.controls(), ["stop", "start"]);
    assert!(runtime.signals.borrow().is_empty());
    assert!(f.journal().is_none());
    assert!(!f.paths.gemini_dir().join(UnixLayout::Legacy.cli()).exists());
    let native = native_lease(&f.paths, SharedNativeScope::Linux, true).unwrap();
    assert!(native.require_clear().is_ok());
    assert!(crate::app::recovery_inspect::review_binding_for_native(
        &f.paths.data_dir,
        AccountProvider::Agy,
        &native,
    )
    .is_err());
}

fn write_missing_token_journal(f: &SwitchFixture) {
    let store = f.store();
    let original_active = store.load().unwrap().active;
    let payload = AgyTransactionPayload {
        was_running: false,
        target_credential_id: f.target.clone(),
        old_file_existed: true,
        original_token_b64: Some(STANDARD.encode(&f.original)),
        original_jetski_b64: None,
        original_cred_b64: None,
        original_app_storage_b64: None,
        app_storage_existed: false,
        app_storage_prev_username: None,
        app_storage_prev_gcp_tos: None,
        app_storage_written_username: None,
        app_storage_written_gcp_tos: None,
        settings_route: None,
        previous_active: original_active,
        interrupted_pids: vec![],
    };
    fs::remove_file(&f.live).unwrap();
    save_tx(
        &f.paths.data_dir,
        &store.crypto,
        "linux",
        AgyTxPhase::Writing,
        &payload,
    )
    .unwrap();
}

#[test]
fn legacy_unfenced_journal_is_never_adopted_from_current_native_paths() {
    let f = SwitchFixture::new();
    let original_active = f.store().load().unwrap().active;
    write_missing_token_journal(&f);
    let journal = fs::read(f.paths.data_dir.join(super::super::TX_FILE)).unwrap();
    let runtime = MockRuntime::default();
    runtime.version.set("1.5.27");
    assert!(matches!(
        recover_with(&f.paths, &runtime),
        Err(CoreError::RecoveryRequired(message)) if message.contains("original native resource scope")
    ));
    assert!(runtime.commands.borrow().is_empty());
    assert!(!f.live.exists());
    assert_eq!(
        fs::read(f.paths.data_dir.join(super::super::TX_FILE)).unwrap(),
        journal
    );
    assert!(f.store().load().unwrap().active == original_active);
    let guard = native_lease(&f.paths, SharedNativeScope::Linux, true).unwrap();
    assert!(!guard.has_pending().unwrap());
}

#[test]
fn legacy_journal_never_recreates_a_missing_token_on_unified_or_unknown_version() {
    for version in ["1.6.4", "1.6.3", "unrecognized"] {
        let f = SwitchFixture::new();
        let store = f.store();
        let original_active = store.load().unwrap().active;
        // Model a current, correctly fenced switch interrupted in Writing;
        // the separate historical fixture above must not be auto-adopted.
        {
            let guard = native_lease(&f.paths, SharedNativeScope::Linux, true).unwrap();
            guard.mark_pending().unwrap();
        }
        write_missing_token_journal(&f);
        let runtime = MockRuntime::default();
        runtime.active.set("inactive");
        runtime.version.set(version);
        assert!(matches!(
            recover_with(&f.paths, &runtime),
            Err(CoreError::RecoveryRequired(_))
        ));
        assert!(!f.live.exists());
        assert!(runtime.controls().is_empty());
        assert_eq!(f.journal(), Some(("writing".into(), true)));
        assert!(store.load().unwrap().active == original_active);
    }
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
    assert_eq!(runtime.controls(), ["stop"]);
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
    assert_eq!(result.version.as_deref(), Some("1.5.27"));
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
        // A failed native command is uncertain until explicit local recovery.
        assert!(recover_with(&paths, &runtime).is_ok());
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
    assert!(recover_with(&paths, &runtime).is_ok());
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
        assert_eq!(result.details.unwrap()["previous_version"], "1.5.27");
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
        assert!(recover_with(&paths, &runtime).is_ok());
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

    fn use_business_target(&mut self) {
        let id = {
            let store = self.store();
            let mut vault = store.load().unwrap();
            let id = vault
                .archive_outgoing_slot(SUBJECT, None, business_token("business-target-refresh"))
                .unwrap();
            store.save(&vault).unwrap();
            id
        };
        self.target = id;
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
    let runtime = MockRuntime::default();
    runtime.active.set("inactive");
    f.switch(&runtime).unwrap();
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
