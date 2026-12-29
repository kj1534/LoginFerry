use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, VecDeque},
    fs,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

use acct_protocol::ScheduleBackend;
use tempfile::TempDir;

use super::*;

const TIMER_PATH: &str = "/home/tester/.config/systemd/user/acct-warmup-codex.timer";
const SERVICE_PATH: &str = "/home/tester/.config/systemd/user/acct-warmup-codex.service";
const TIMER_TEXT: &str = "[Timer]\nOnCalendar=*-*-* 09:30:00\n";
const SERVICE_TEXT: &str = "[Service]\nExecStart=/bin/acct-old\n";

/// A timer that is installed, enabled, and running.
fn running_timer(runtime: &MockRuntime) {
    runtime.script_success(
        "systemctl",
        &["--user", "is-enabled", SYSTEMD_TIMER],
        "enabled\n",
    );
    runtime.script_success(
        "systemctl",
        &["--user", "is-active", SYSTEMD_TIMER],
        "active\n",
    );
}

/// A timer whose unit files are installed but which the user switched off.
fn stopped_timer(runtime: &MockRuntime) {
    runtime.script(
        "systemctl",
        &["--user", "is-enabled", SYSTEMD_TIMER],
        RunOutput {
            success: false,
            stdout: "disabled\n".into(),
            ..Default::default()
        },
    );
    runtime.script(
        "systemctl",
        &["--user", "is-active", SYSTEMD_TIMER],
        RunOutput {
            success: false,
            stdout: "inactive\n".into(),
            ..Default::default()
        },
    );
}

fn tempdir() -> TempDir {
    // Test temp roots can be redirected by the OS through a profile symlink.
    TempDir::new_in(std::env::temp_dir().canonicalize().unwrap()).unwrap()
}

fn paths(tmp: &TempDir) -> Paths {
    Paths::from_dirs(
        tmp.path().join("home"),
        tmp.path().join("data"),
        Some(tmp.path().join("desktop")),
        None,
    )
}

fn register_slot(paths: &Paths, alias: &str) {
    let home = paths.codex_accounts_root.join(alias);
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join("auth.json"), b"{}").unwrap();
}

fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

/// `crontab -l` for a user without a crontab.
fn no_crontab(runtime: &MockRuntime) {
    runtime.script(
        "crontab",
        &["-l"],
        RunOutput {
            success: false,
            stderr: "crontab: no crontab for tester\n".into(),
            ..Default::default()
        },
    );
}

/// `schtasks` reporting that the task does not exist, together with the CSV
/// task list that confirms the absence.
fn absent_task(runtime: &MockRuntime, args: &[&str]) {
    runtime.script(
        "schtasks.exe",
        args,
        RunOutput {
            success: false,
            stderr: "ERROR: The system cannot find the file specified.\n".into(),
            ..Default::default()
        },
    );
    absent_task_list(runtime);
}

/// `/Query /FO CSV /NH` for a host whose only tasks are unrelated.
fn absent_task_list(runtime: &MockRuntime) {
    runtime.script_success(
        "schtasks.exe",
        &["/Query", "/FO", "CSV", "/NH"],
        "\"\\Microsoft\\Windows\\Defrag\\ScheduledDefrag\",\"N/A\",\"Ready\"\n",
    );
}

/// `/Query /FO CSV /NH` still listing the AccountSwitcher task.
fn present_task_list(runtime: &MockRuntime) {
    runtime.script_success(
        "schtasks.exe",
        &["/Query", "/FO", "CSV", "/NH"],
        "\"\\AccountSwitcher-Warmup-Codex\",\"2026-01-01 00:00:00\",\"Ready\"\n",
    );
}

/// A lock directory private to one mock, so tests running in parallel never
/// contend on the per-user scheduler lock.
fn test_lock_dir() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!(
        "acct-schedule-lock-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RunCall {
    program: String,
    args: Vec<String>,
    stdin: Option<String>,
}

#[derive(Default)]
struct MockRuntime {
    platform: Option<SchedulePlatform>,
    native_boot: Cell<[u8; 32]>,
    exe: PathBuf,
    missing_windows_launcher: bool,
    home: PathBuf,
    lock_dir: PathBuf,
    legacy_lock_dir: Option<PathBuf>,
    config_home: Option<PathBuf>,
    linger: Option<bool>,
    files: RefCell<BTreeMap<PathBuf, String>>,
    runs: RefCell<Vec<RunCall>>,
    /// Every command and file operation in the order it happened, so a test can
    /// check that state is restored while the unit files still exist.
    events: RefCell<Vec<String>>,
    scripted: RefCell<Vec<(Vec<String>, RunOutput)>>,
    sequences: RefCell<Vec<(Vec<String>, VecDeque<RunOutput>)>>,
    failures: RefCell<Vec<(Vec<String>, String)>>,
    recovery_failures: RefCell<Vec<(Vec<String>, String)>>,
    allowed: RefCell<Vec<String>>,
    unavailable: RefCell<Vec<String>>,
    unusable: RefCell<Vec<String>>,
}

impl MockRuntime {
    fn new(platform: SchedulePlatform) -> Self {
        let (exe, home) = match platform {
            SchedulePlatform::Windows => (
                PathBuf::from(r"C:\Tools\acct.exe"),
                PathBuf::from(r"C:\Users\tester"),
            ),
            SchedulePlatform::Linux => (
                PathBuf::from("/usr/local/bin/acct"),
                PathBuf::from("/home/tester"),
            ),
        };
        Self {
            platform: Some(platform),
            native_boot: Cell::new([1; 32]),
            exe,
            home,
            lock_dir: test_lock_dir(),
            linger: Some(true),
            ..Default::default()
        }
    }

    fn windows() -> Self {
        Self::new(SchedulePlatform::Windows)
    }

    fn linux() -> Self {
        Self::new(SchedulePlatform::Linux)
    }

    fn script(&self, program: &str, args: &[&str], output: RunOutput) {
        let key = std::iter::once(program.to_string())
            .chain(args.iter().map(|arg| arg.to_string()))
            .collect();
        self.scripted.borrow_mut().push((key, output));
    }

    fn script_success(&self, program: &str, args: &[&str], stdout: &str) {
        self.script(
            program,
            args,
            RunOutput {
                success: true,
                stdout: stdout.to_string(),
                ..Default::default()
            },
        );
    }

    /// Script the successive results of a command that is called more than
    /// once, such as a `crontab -` install followed by its rollback.
    fn script_sequence(&self, program: &str, args: &[&str], outputs: Vec<RunOutput>) {
        let key = std::iter::once(program.to_string())
            .chain(args.iter().map(|arg| arg.to_string()))
            .collect();
        self.sequences.borrow_mut().push((key, outputs.into()));
    }

    fn allow(&self, program: &str) {
        self.allowed.borrow_mut().push(program.to_string());
    }

    /// Script a command that starts but fails, such as a timeout.
    fn fail(&self, program: &str, args: &[&str], message: &str) {
        let key = std::iter::once(program.to_string())
            .chain(args.iter().map(|arg| arg.to_string()))
            .collect();
        self.failures.borrow_mut().push((key, message.to_string()));
    }

    /// A native command whose original tree could not be confirmed stopped.
    fn fail_recovery(&self, program: &str, args: &[&str], message: &str) {
        let key = std::iter::once(program.to_string())
            .chain(args.iter().map(|arg| arg.to_string()))
            .collect();
        self.recovery_failures
            .borrow_mut()
            .push((key, message.to_string()));
    }

    /// A program that is not installed at all.
    fn mark_unavailable(&self, program: &str) {
        self.unavailable.borrow_mut().push(program.to_string());
    }

    /// A program that exists but cannot be executed.
    fn mark_unusable(&self, program: &str) {
        self.unusable.borrow_mut().push(program.to_string());
    }

    fn file(&self, path: &str, contents: &str) {
        self.files
            .borrow_mut()
            .insert(PathBuf::from(path), contents.to_string());
    }

    fn file_text(&self, path: &str) -> Option<String> {
        self.files.borrow().get(Path::new(path)).cloned()
    }

    fn calls(&self, program: &str) -> Vec<RunCall> {
        self.runs
            .borrow()
            .iter()
            .filter(|call| call.program == program)
            .cloned()
            .collect()
    }

    fn events(&self) -> Vec<String> {
        self.events.borrow().clone()
    }

    fn last(&self, program: &str) -> RunCall {
        self.calls(program).pop().expect("recorded call")
    }
}

impl ScheduleRuntime for MockRuntime {
    fn fleet_machine_id(&self) -> Result<String, CoreError> {
        Ok("synthetic-machine-id".into())
    }
    fn native_boot_generation(&self) -> Result<[u8; 32], CoreError> {
        Ok(self.native_boot.get())
    }
    fn platform(&self) -> SchedulePlatform {
        self.platform.expect("mock platform")
    }

    fn exe_path(&self) -> Result<PathBuf, CoreError> {
        Ok(self.exe.clone())
    }

    fn windows_scheduled_exe(&self, exe: &Path) -> Result<PathBuf, CoreError> {
        if self.missing_windows_launcher {
            return Err(CoreError::CommandFailed(
                "Missing scheduler companion".into(),
            ));
        }
        Ok(exe.with_file_name(WINDOWS_LAUNCHER))
    }

    fn home_dir(&self) -> Result<PathBuf, CoreError> {
        Ok(self.home.clone())
    }

    fn config_home(&self) -> Option<PathBuf> {
        self.config_home.clone()
    }

    fn run(
        &self,
        program: &str,
        args: &[String],
        stdin: Option<&str>,
    ) -> Result<RunOutput, CoreError> {
        self.runs.borrow_mut().push(RunCall {
            program: program.to_string(),
            args: args.to_vec(),
            stdin: stdin.map(str::to_string),
        });
        self.events
            .borrow_mut()
            .push(format!("{program} {}", args.join(" ")));
        if self.unavailable.borrow().iter().any(|name| name == program) {
            // Mirrors `RealRuntime`, which reports an uninstalled binary as
            // `NotFound` rather than as a failed command.
            return Err(CoreError::Io(std::io::Error::from(
                std::io::ErrorKind::NotFound,
            )));
        }
        if self.unusable.borrow().iter().any(|name| name == program) {
            // Mirrors `RealRuntime`, which reports a binary the OS refuses to
            // execute with its own error kind instead of as missing.
            return Err(CoreError::Io(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied,
            )));
        }
        let key: Vec<String> = std::iter::once(program.to_string())
            .chain(args.iter().cloned())
            .collect();
        if let Some(output) = self
            .sequences
            .borrow_mut()
            .iter_mut()
            .find(|(expected, outputs)| *expected == key && !outputs.is_empty())
            .and_then(|(_, outputs)| outputs.pop_front())
        {
            return Ok(output);
        }
        if let Some((_, message)) = self
            .recovery_failures
            .borrow()
            .iter()
            .rev()
            .find(|(expected, _)| *expected == key)
        {
            return Err(CoreError::RecoveryRequired(message.clone()));
        }
        if let Some((_, message)) = self
            .failures
            .borrow()
            .iter()
            .rev()
            .find(|(expected, _)| *expected == key)
        {
            return Err(CoreError::CommandFailed(message.clone()));
        }
        let scripted = self
            .scripted
            .borrow()
            .iter()
            .rev()
            .find(|(expected, _)| *expected == key)
            .map(|(_, output)| output.clone());
        if let Some(output) = scripted {
            return Ok(output);
        }
        if self.allowed.borrow().iter().any(|name| name == program) {
            return Ok(RunOutput {
                success: true,
                ..Default::default()
            });
        }
        Ok(RunOutput::default())
    }

    fn read_file(&self, path: &Path) -> Result<Option<String>, CoreError> {
        Ok(self.files.borrow().get(path).cloned())
    }

    fn write_file(&self, path: &Path, contents: &str) -> Result<(), CoreError> {
        self.files
            .borrow_mut()
            .insert(path.to_path_buf(), contents.to_string());
        self.events
            .borrow_mut()
            .push(format!("write {}", path.display()));
        Ok(())
    }

    fn remove_file(&self, path: &Path) -> Result<(), CoreError> {
        self.files.borrow_mut().remove(path);
        self.events
            .borrow_mut()
            .push(format!("remove {}", path.display()));
        Ok(())
    }

    fn linger_enabled(&self) -> Option<bool> {
        self.linger
    }

    fn lock_dir(&self) -> Result<PathBuf, CoreError> {
        Ok(self.lock_dir.clone())
    }

    fn legacy_lock_dir(&self) -> Option<PathBuf> {
        self.legacy_lock_dir.clone()
    }
}

// ---------------------------------------------------------------------------
// Request validation
// ---------------------------------------------------------------------------

#[test]
fn request_rejects_conflicting_or_out_of_range_schedules() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();

    let both = WarmupScheduleRequest {
        interval_mins: Some(60),
        cron: Some("0 9 * * *".into()),
        all: true,
        ..Default::default()
    };
    assert!(matches!(
        warmup_enable_with(&paths, both, &runtime).unwrap_err(),
        CoreError::InvalidArgs(_)
    ));

    for mins in [0, MAX_INTERVAL_MINS + 1] {
        let request = WarmupScheduleRequest {
            interval_mins: Some(mins),
            all: true,
            ..Default::default()
        };
        assert!(matches!(
            warmup_enable_with(&paths, request, &runtime).unwrap_err(),
            CoreError::InvalidArgs(_)
        ));
    }
}

#[test]
fn cron_validation_rejects_injection_and_malformed_expressions() {
    let invalid = [
        "",
        "   ",
        "* * * *",
        "* * * * * *",
        "* * * * *\nrm -rf /",
        "0\t0 * * * *",
        "0 0 * * *; rm -rf /",
        "0 0 * * * $(id)",
        "0 0 * * * `id`",
        "0 0 * * * > /tmp/x",
        "0 0 * * * \"quoted\"",
        "0 0 * * * 'quoted'",
        "0 0 * * * && echo",
        "0 0 * * * | tee",
        "60 * * * *",
        "* 24 * * *",
        "* * 0 * *",
        "* * 32 * *",
        "* * * 13 *",
        "* * * * 8",
        "5-1 * * * *",
        "*/0 * * * *",
        "0,,0 * * * *",
        "0 0 * * 1-5,9",
        "a b c d e",
    ];
    for cron in invalid {
        assert!(
            CronSpec::parse(cron).is_err(),
            "{cron:?} should be rejected"
        );
    }
    for cron in [
        "* * * * *",
        "*/15 * * * *",
        "0 9 * * 1-5",
        "0 0 1,15 * *",
        "30 2 * * 0",
        "0 0 * * 7",
    ] {
        assert!(CronSpec::parse(cron).is_ok(), "{cron:?} should be accepted");
    }
}

#[test]
fn account_selection_is_validated_against_registered_slots() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    register_slot(&paths, "alpha");
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    no_crontab(&runtime);

    for (accounts, all) in [
        (vec!["alpha".to_string()], true),
        (vec!["missing".to_string()], false),
        (vec!["has space".to_string()], false),
        (vec!["../escape".to_string()], false),
    ] {
        let request = WarmupScheduleRequest {
            interval_mins: Some(60),
            accounts,
            all,
            ..Default::default()
        };
        assert!(matches!(
            warmup_enable_with(&paths, request, &runtime).unwrap_err(),
            CoreError::InvalidArgs(_)
        ));
    }

    let duplicated = WarmupScheduleRequest {
        interval_mins: Some(60),
        accounts: vec!["alpha".into(), "alpha".into()],
        ..Default::default()
    };
    let data = warmup_enable_with(&paths, duplicated, &runtime).unwrap();
    assert_eq!(data.accounts, ["alpha"]);

    let empty = WarmupScheduleRequest {
        interval_mins: Some(60),
        ..Default::default()
    };
    let data = warmup_enable_with(&paths, empty, &runtime).unwrap();
    assert!(data.all);
    assert!(data.accounts.is_empty());
}

#[test]
fn scheduled_command_rejects_unsafe_paths() {
    let tmp = tempdir();
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");

    for data_dir in ["bad\"dir", "bad;dir", "bad\ndir", "bad%dir"] {
        let paths = Paths::from_dirs(
            tmp.path().join("home"),
            tmp.path().join(data_dir),
            Some(tmp.path().join("desktop")),
            None,
        );
        let error =
            warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime).unwrap_err();
        assert!(
            matches!(error, CoreError::InvalidArgs(_)),
            "{data_dir}: {error}"
        );
    }

    let paths = paths(&tmp);
    let mut runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.exe = PathBuf::from("/tmp/$(id)/acct");
    let error = warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime).unwrap_err();
    assert!(matches!(error, CoreError::InvalidArgs(_)), "{error}");
}

#[test]
fn scheduled_command_carries_targets_and_data_dir() {
    let plan = Plan {
        fleet_tick: None,
        after_reset: false,
        jitter_mins: 0,
        schedule: Schedule::Interval(240),
        targets: Targets::Accounts(vec!["alpha".into(), "beta".into()]),
        bindings: None,
    };
    let command = scheduled_command(
        Path::new("/usr/local/bin/acct"),
        Path::new("/var/lib/acct"),
        &plan,
    )
    .unwrap();
    assert_eq!(
        command,
        args(&[
            "/usr/local/bin/acct",
            "--json",
            "--data-dir",
            "/var/lib/acct",
            "warmup",
            "codex",
            "alpha",
            "beta"
        ])
    );
    assert_eq!(
        windows_command_line(&command),
        "/usr/local/bin/acct --json --data-dir /var/lib/acct warmup codex alpha beta"
    );
    assert_eq!(
        systemd_exec_start(&command),
        "/usr/local/bin/acct --json --data-dir /var/lib/acct warmup codex alpha beta"
    );
    assert_eq!(
        single_quoted_command(&command),
        "'/usr/local/bin/acct' '--json' '--data-dir' '/var/lib/acct' 'warmup' 'codex' 'alpha' 'beta'"
    );
}

#[test]
fn windows_command_line_quotes_per_command_line_to_argv() {
    assert_eq!(windows_quote("C:\\Tools\\acct.exe"), r"C:\Tools\acct.exe");
    assert_eq!(windows_quote("C:\\Data Dir"), r#""C:\Data Dir""#);
    // A trailing backslash would escape the closing quote unless it is doubled.
    assert_eq!(windows_quote(r"C:\Data Dir\"), r#""C:\Data Dir\\""#);
    assert_eq!(windows_quote(""), "\"\"");

    let line = windows_command_line(&args(&[
        r"C:\Tools\acct.exe",
        "--data-dir",
        r"C:\Data Dir\",
    ]));
    assert_eq!(
        split_windows_command(&line),
        args(&[r"C:\Tools\acct.exe", "--data-dir", r"C:\Data Dir\"])
    );
    assert_eq!(
        split_windows_command(r#""C:\Tools\acct.exe" --json warmup codex --all"#),
        args(&[r"C:\Tools\acct.exe", "--json", "warmup", "codex", "--all"])
    );
}

#[test]
fn systemd_exec_start_escapes_backslashes_and_round_trips() {
    let command = args(&[
        r"C:\Tools\acct.exe",
        "--data-dir",
        r"C:\Data Dir",
        "warmup",
        "codex",
        "--all",
    ]);
    let line = systemd_exec_start(&command);
    assert_eq!(
        line,
        r#""C:\\Tools\\acct.exe" --data-dir "C:\\Data Dir" warmup codex --all"#
    );
    assert_eq!(split_systemd_command(&line), command);
    assert_eq!(
        split_systemd_command("acct --data-dir \"/var/lib/account switcher\" warmup"),
        args(&["acct", "--data-dir", "/var/lib/account switcher", "warmup"])
    );
}

#[test]
fn relative_paths_are_resolved_before_the_command_is_built() {
    let relative = Path::new("relative-data");
    let resolved = absolute_path(relative, SchedulePlatform::Linux).unwrap();
    assert!(resolved.is_absolute(), "{}", resolved.display());
    assert!(resolved.ends_with(relative));

    let absolute = Path::new("/var/lib/acct");
    assert_eq!(
        absolute_path(absolute, SchedulePlatform::Linux).unwrap(),
        absolute
    );

    let plan = Plan {
        fleet_tick: None,
        after_reset: false,
        jitter_mins: 0,
        schedule: Schedule::Interval(240),
        targets: Targets::All,
        bindings: None,
    };
    let command = scheduled_command(&resolved, &resolved, &plan).unwrap();
    let expected = resolved.to_string_lossy();
    assert_eq!(command[0], expected.as_ref());
    assert_eq!(command[3], expected.as_ref());
}

#[test]
fn drive_relative_windows_paths_are_resolved_to_a_full_path() {
    // `\AccountSwitcher` has a root but no drive, so a scheduler running from
    // another drive would resolve it elsewhere; it must be made absolute here.
    let drive_relative = Path::new(r"\AccountSwitcher");
    assert!(!drive_relative.is_absolute());
    let resolved = absolute_path(drive_relative, SchedulePlatform::Windows).unwrap();
    assert!(resolved.is_absolute(), "{}", resolved.display());
    assert!(resolved.ends_with(drive_relative));
    assert_ne!(resolved, drive_relative);

    // A rooted POSIX path stays untouched for the Linux backends.
    let posix = Path::new("/home/tester/data");
    assert_eq!(
        absolute_path(posix, SchedulePlatform::Linux).unwrap(),
        posix
    );
}

// ---------------------------------------------------------------------------
// Windows Task Scheduler
// ---------------------------------------------------------------------------

#[test]
fn windows_interval_mapping_uses_native_schedules() {
    for (mins, trigger) in [
        (30, vec!["/F", "/SC", "MINUTE", "/MO", "30"]),
        (240, vec!["/F", "/SC", "HOURLY", "/MO", "4", "/ST", "00:00"]),
        (1440, vec!["/F", "/SC", "DAILY", "/MO", "1", "/ST", "00:00"]),
    ] {
        let tmp = tempdir();
        let paths = paths(&tmp);
        let runtime = MockRuntime::windows();
        runtime.allow("schtasks.exe");
        let request = WarmupScheduleRequest {
            interval_mins: Some(mins),
            all: true,
            ..Default::default()
        };
        let data = warmup_enable_with(&paths, request, &runtime).unwrap();
        let call = runtime.last("schtasks.exe");
        assert_eq!(&call.args[..3], ["/Create", "/TN", TASK_NAME]);
        assert_eq!(call.args[3], "/TR");
        assert!(call.args[4].contains("acct-scheduled.exe"));
        assert!(call.args[4].contains("warmup codex --all"));
        assert_eq!(call.args[5..], args(&trigger)[..]);
        assert!(data.enabled);
        assert_eq!(data.backend, Some(ScheduleBackend::Schtasks));
        assert_eq!(data.task_name.as_deref(), Some(TASK_NAME));
        assert_eq!(data.interval_mins, Some(mins));
        assert_eq!(data.cron, None);
        assert!(data.all);
        assert_eq!(data.command.as_deref(), Some(call.args[4].as_str()));
        assert!(data.warning.as_deref().unwrap().contains("fixed snapshot"));
    }
}

#[test]
fn missing_windows_companion_never_creates_a_console_task() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let mut runtime = MockRuntime::windows();
    runtime.missing_windows_launcher = true;
    let request = WarmupScheduleRequest {
        all: true,
        ..Default::default()
    };
    let error = warmup_enable_with(&paths, request, &runtime).unwrap_err();
    assert!(error.to_string().contains("scheduler companion"));
    assert!(runtime.calls("schtasks.exe").is_empty());
}

#[test]
fn windows_companion_requires_the_same_directory_regular_binaries() {
    let tmp = tempdir();
    let acct = tmp.path().join("acct.exe");
    let helper = tmp.path().join(WINDOWS_LAUNCHER);
    std::fs::write(&acct, b"fixture").unwrap();
    assert!(windows_scheduled_exe(&acct).is_err());
    std::fs::create_dir(&helper).unwrap();
    assert!(windows_scheduled_exe(&acct).is_err());
    std::fs::remove_dir(&helper).unwrap();
    std::fs::write(&helper, b"fixture").unwrap();
    assert_eq!(windows_scheduled_exe(&acct).unwrap(), helper);
    assert!(windows_scheduled_exe(&tmp.path().join("renamed.exe")).is_err());
}

#[test]
fn windows_companion_accepts_only_the_fixed_scheduled_cli_shape() {
    let tmp = tempdir();
    let base = vec![
        "--json".to_owned(),
        "--data-dir".to_owned(),
        tmp.path().to_string_lossy().into_owned(),
        "warmup".to_owned(),
        "codex".to_owned(),
    ];
    for accepted in [
        vec!["--all"],
        vec!["first", "second"],
        vec!["first", "--jitter-mins", "15"],
    ] {
        let mut candidate = base.clone();
        candidate.extend(args(&accepted));
        assert!(validate_windows_scheduled_args(&candidate).is_ok());
    }
    for rejected in [
        vec![],
        vec!["--all", "first"],
        vec!["--help"],
        vec!["--all", "--jitter-mins", "0"],
        vec!["first", "--timeout-secs", "90"],
        vec!["first", "--jitter-mins", "1441"],
    ] {
        let mut candidate = base.clone();
        candidate.extend(args(&rejected));
        assert!(validate_windows_scheduled_args(&candidate).is_err());
    }
    let mut candidate = base;
    candidate[3] = "quota".into();
    candidate.push("--all".into());
    assert!(validate_windows_scheduled_args(&candidate).is_err());
}

#[test]
fn windows_cron_mapping_uses_native_schedules() {
    for (cron, trigger) in [
        (
            "*/15 * * * *",
            vec!["/F", "/SC", "MINUTE", "/MO", "15", "/ST", "00:00"],
        ),
        (
            "*/30 * * * *",
            vec!["/F", "/SC", "MINUTE", "/MO", "30", "/ST", "00:00"],
        ),
        (
            "0 * * * *",
            vec!["/F", "/SC", "HOURLY", "/MO", "1", "/ST", "00:00"],
        ),
        (
            "5 */2 * * *",
            vec!["/F", "/SC", "HOURLY", "/MO", "2", "/ST", "00:05"],
        ),
        (
            "30 9 * * *",
            vec!["/F", "/SC", "DAILY", "/MO", "1", "/ST", "09:30"],
        ),
        (
            "30 9 1 * *",
            vec![
                "/F", "/SC", "MONTHLY", "/MO", "1", "/D", "1", "/ST", "09:30",
            ],
        ),
        (
            "30 9 * * 1",
            vec![
                "/F", "/SC", "WEEKLY", "/MO", "1", "/D", "MON", "/ST", "09:30",
            ],
        ),
        (
            "0 9 * * 0",
            vec![
                "/F", "/SC", "WEEKLY", "/MO", "1", "/D", "SUN", "/ST", "09:00",
            ],
        ),
    ] {
        let tmp = tempdir();
        let paths = paths(&tmp);
        let runtime = MockRuntime::windows();
        runtime.allow("schtasks.exe");
        let request = WarmupScheduleRequest {
            cron: Some(cron.into()),
            all: true,
            ..Default::default()
        };
        let data = warmup_enable_with(&paths, request, &runtime).unwrap();
        let call = runtime.last("schtasks.exe");
        assert_eq!(call.args[5..], args(&trigger)[..], "{cron}");
        assert_eq!(data.cron.as_deref(), Some(cron));
        assert_eq!(data.interval_mins, None);
    }
}

#[test]
fn windows_rejects_unsupported_intervals_and_cron() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    for mins in [1441, 2880, 10080] {
        let runtime = MockRuntime::windows();
        let request = WarmupScheduleRequest {
            interval_mins: Some(mins),
            all: true,
            ..Default::default()
        };
        let error = warmup_enable_with(&paths, request, &runtime).unwrap_err();
        assert!(
            matches!(error, CoreError::InvalidArgs(_)),
            "{mins}: {error}"
        );
        assert!(runtime.calls("schtasks.exe").is_empty());
    }
    for cron in [
        "*/7 * * * *",
        "*/90 * * * *",
        "5 */5 * * *",
        "5 */25 * * *",
        "0 9 1 * 1",
        "0 9 * 1 *",
        "0 9 * * 1-5",
        "0 9,18 * * *",
    ] {
        let runtime = MockRuntime::windows();
        let request = WarmupScheduleRequest {
            cron: Some(cron.into()),
            all: true,
            ..Default::default()
        };
        let error = warmup_enable_with(&paths, request, &runtime).unwrap_err();
        assert!(
            matches!(error, CoreError::InvalidArgs(_)),
            "{cron}: {error}"
        );
        assert!(runtime.calls("schtasks.exe").is_empty(), "{cron}");
    }
}

#[test]
fn windows_status_reports_missing_tasks_as_disabled() {
    let tmp = tempdir();
    let runtime = MockRuntime::windows();
    absent_task(&runtime, &["/Query", "/TN", TASK_NAME, "/XML"]);
    let data = warmup_status_with(&paths(&tmp), &runtime).unwrap();
    assert!(!data.enabled);
    assert_eq!(data.backend, Some(ScheduleBackend::Schtasks));
    assert_eq!(data.task_name.as_deref(), Some(TASK_NAME));
    // The localized failure plus the CSV task list that confirms the absence.
    assert_eq!(runtime.calls("schtasks.exe").len(), 2);
}

#[test]
fn windows_status_propagates_real_query_failures() {
    let tmp = tempdir();
    let runtime = MockRuntime::windows();
    runtime.script(
        "schtasks.exe",
        &["/Query", "/TN", TASK_NAME, "/XML"],
        RunOutput {
            success: false,
            stderr: "ERROR: Access is denied.\n".into(),
            ..Default::default()
        },
    );
    let error = warmup_status_with(&paths(&tmp), &runtime).unwrap_err();
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");
}

#[test]
fn windows_status_keeps_legacy_and_companion_task_definitions_readable() {
    let old = parse_task_xml(INTERVAL_XML);
    let companion_xml = INTERVAL_XML.replace("acct.exe", WINDOWS_LAUNCHER);
    let new = parse_task_xml(&companion_xml);
    assert_eq!(new.enabled, old.enabled);
    assert_eq!(new.all, old.all);
    assert_eq!(new.accounts, old.accounts);
    assert_eq!(new.interval_mins, old.interval_mins);
    assert_eq!(new.cron, old.cron);
    assert!(new.command.unwrap().contains(WINDOWS_LAUNCHER));
}

#[test]
fn windows_status_parses_the_task_xml() {
    let tmp = tempdir();
    let runtime = MockRuntime::windows();
    runtime.script_success(
        "schtasks.exe",
        &["/Query", "/TN", TASK_NAME, "/XML"],
        INTERVAL_XML,
    );
    let data = warmup_status_with(&paths(&tmp), &runtime).unwrap();
    assert!(data.enabled);
    assert_eq!(data.backend, Some(ScheduleBackend::Schtasks));
    assert_eq!(data.interval_mins, None);
    // A midnight-anchored repetition is indistinguishable from the cron step
    // that produced it, so it reads back as cron.
    assert_eq!(data.cron.as_deref(), Some("0 */4 * * *"));
    assert!(data.all);
    assert_eq!(
        data.command.as_deref(),
        Some(r#""C:\Tools\acct.exe" --json --data-dir "C:\Data Dir" warmup codex --all"#)
    );

    runtime.script_success(
        "schtasks.exe",
        &["/Query", "/TN", TASK_NAME, "/XML"],
        WEEKLY_XML,
    );
    let data = warmup_status_with(&paths(&tmp), &runtime).unwrap();
    assert_eq!(data.cron.as_deref(), Some("30 9 * * 1"));
    assert_eq!(data.interval_mins, None);
    assert!(!data.all);
    assert_eq!(data.accounts, ["alpha", "beta"]);

    runtime.script_success(
        "schtasks.exe",
        &["/Query", "/TN", TASK_NAME, "/XML"],
        MONTHLY_XML,
    );
    let data = warmup_status_with(&paths(&tmp), &runtime).unwrap();
    assert_eq!(data.cron.as_deref(), Some("30 9 1 * *"));
    assert_eq!(data.interval_mins, None);
}

#[test]
fn windows_status_reads_the_task_level_enabled_flag() {
    let disabled = INTERVAL_XML.replace(
        "</Actions>",
        "</Actions><Settings><Enabled>false</Enabled></Settings>",
    );
    assert!(!parse_task_xml(&disabled).enabled);
    assert!(parse_task_xml(INTERVAL_XML).enabled);

    let trigger_only = INTERVAL_XML.replace("<Enabled>true</Enabled>", "<Enabled>false</Enabled>");
    assert!(
        parse_task_xml(&trigger_only).enabled,
        "a disabled trigger is not a disabled task"
    );
}

#[test]
fn windows_trigger_parsing_handles_native_variants() {
    // `--interval-mins 240` and `0 */4 * * *` produce the same trigger, which
    // reads back as the cron expression.
    assert_eq!(
        parse_trigger(INTERVAL_XML),
        (None, Some("0 */4 * * *".into()))
    );
    assert_eq!(
        parse_trigger(&INTERVAL_XML.replace("PT4H", "PT15M")),
        (None, Some("*/15 * * * *".into()))
    );
    // A minute step that does not divide an hour cannot be a cron cadence.
    assert_eq!(
        parse_trigger(&INTERVAL_XML.replace("PT4H", "PT7M")),
        (Some(7), None)
    );
    // A repetition that starts off midnight repeats from that offset.
    assert_eq!(
        parse_trigger(&INTERVAL_XML.replace("T00:00", "T09:30")),
        (Some(240), None)
    );
    assert_eq!(
        parse_trigger(
            &INTERVAL_XML
                .replace("PT4H", "PT2H")
                .replace("T00:00", "T00:05")
        ),
        (None, Some("5 */2 * * *".into()))
    );
    assert_eq!(parse_trigger(DAILY_XML), (None, Some("0 0 * * *".into())));
    assert_eq!(
        parse_trigger(&DAILY_XML.replace("T00:00", "T09:30")),
        (None, Some("30 9 * * *".into()))
    );
    assert_eq!(parse_trigger(WEEKLY_XML), (None, Some("30 9 * * 1".into())));
    assert_eq!(
        parse_trigger(MONTHLY_XML),
        (None, Some("30 9 1 * *".into()))
    );
}

#[test]
fn windows_trigger_readback_round_trips_cron_steps() {
    for (cron, xml) in [
        ("*/15 * * * *", INTERVAL_XML.replace("PT4H", "PT15M")),
        ("*/30 * * * *", INTERVAL_XML.replace("PT4H", "PT30M")),
        ("0 * * * *", INTERVAL_XML.replace("PT4H", "PT1H")),
        (
            "5 */2 * * *",
            INTERVAL_XML
                .replace("PT4H", "PT2H")
                .replace("T00:00", "T00:05"),
        ),
        ("0 */4 * * *", INTERVAL_XML.to_string()),
    ] {
        assert_eq!(
            parse_trigger(&xml),
            (None, Some(cron.to_string())),
            "{cron}"
        );
    }
    // `* * * * *` maps to `/SC MINUTE /MO 1 /ST 00:00`, which reads back as the
    // same every-minute cron rather than `*/1`.
    assert_eq!(
        parse_trigger(&INTERVAL_XML.replace("PT4H", "PT1M")),
        (None, Some("* * * * *".into()))
    );
}

#[test]
fn windows_disable_is_idempotent() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    for already_absent in [false, true] {
        let runtime = MockRuntime::windows();
        if already_absent {
            absent_task(&runtime, &["/Delete", "/TN", TASK_NAME, "/F"]);
        } else {
            runtime.allow("schtasks.exe");
        }
        let data = warmup_disable_with(&paths, &runtime).unwrap();
        assert!(!data.enabled);
        assert_eq!(data.backend, Some(ScheduleBackend::Schtasks));
        assert_eq!(data.task_name.as_deref(), Some(TASK_NAME));
        let delete = runtime.calls("schtasks.exe").remove(0);
        assert_eq!(delete.args, args(&["/Delete", "/TN", TASK_NAME, "/F"]));
    }
}

#[test]
fn windows_disable_propagates_real_deletion_failures() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::windows();
    let denied = RunOutput {
        success: false,
        stderr: "ERROR: Access is denied.\n".into(),
        ..Default::default()
    };
    runtime.script(
        "schtasks.exe",
        &["/Delete", "/TN", TASK_NAME, "/F"],
        denied.clone(),
    );
    // The task list cannot be read either, so absence is not confirmed.
    runtime.script("schtasks.exe", &["/Query", "/FO", "CSV", "/NH"], denied);
    let error = warmup_disable_with(&paths, &runtime).unwrap_err();
    assert_native_recovery_pending(
        &runtime,
        error,
        "disable",
        "Could not list the Windows scheduled tasks",
    );
}

#[test]
fn windows_disable_accepts_a_task_list_confirmed_absence() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::windows();
    // The localized delete message is unrecognized, but the CSV task list
    // proves the task is gone.
    runtime.script(
        "schtasks.exe",
        &["/Delete", "/TN", TASK_NAME, "/F"],
        RunOutput {
            success: false,
            stderr: "FEHLER: Der Vorgang wurde abgebrochen.\n".into(),
            ..Default::default()
        },
    );
    absent_task_list(&runtime);
    let data = warmup_disable_with(&paths, &runtime).unwrap();
    assert!(!data.enabled);
}

#[test]
fn windows_task_absence_ignores_the_localized_error_text() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    // German and Japanese messages both say the task is missing, but the
    // absence must come from the CSV task list, not from the text.
    for stderr in [
        "FEHLER: Die Datei kann nicht gefunden werden.\n",
        "エラー: 指定されたファイルが見つかりません。\n",
        "ERROR: The system cannot find the file specified.\n",
    ] {
        let runtime = MockRuntime::windows();
        runtime.script(
            "schtasks.exe",
            &["/Query", "/TN", TASK_NAME, "/XML"],
            RunOutput {
                success: false,
                stderr: stderr.into(),
                ..Default::default()
            },
        );
        // The task is still listed, so the query failure is a real error.
        present_task_list(&runtime);
        let error = warmup_status_with(&paths, &runtime).unwrap_err();
        assert!(matches!(error, CoreError::CommandFailed(_)), "{stderr}");
    }
}

#[test]
fn windows_task_absence_requires_a_readable_task_list() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::windows();
    // The localized text says "cannot find", but an unreadable task list is
    // not a confirmation, so the failure is reported.
    runtime.script(
        "schtasks.exe",
        &["/Query", "/TN", TASK_NAME, "/XML"],
        RunOutput {
            success: false,
            stderr: "ERROR: The system cannot find the file specified.\n".into(),
            ..Default::default()
        },
    );
    runtime.script(
        "schtasks.exe",
        &["/Query", "/FO", "CSV", "/NH"],
        RunOutput {
            success: false,
            stderr: "ERROR: Access is denied.\n".into(),
            ..Default::default()
        },
    );
    let error = warmup_status_with(&paths, &runtime).unwrap_err();
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");
}

#[test]
fn task_list_matches_the_quoted_task_path_only() {
    assert!(task_listed(
        "\"\\AccountSwitcher-Warmup-Codex\",\"N/A\",\"Ready\"\n"
    ));
    assert!(task_listed(
        "\"accountswitcher-warmup-codex\",\"N/A\",\"Ready\"\n"
    ));
    assert!(task_listed(
        "\"\\Microsoft\\Windows\\Foo\",\"N/A\",\"Ready\"\n\"AccountSwitcher-Warmup-Codex\",\"N/A\"\n"
    ));
    assert!(!task_listed(""));
    assert!(!task_listed(
        "\"\\Microsoft\\Windows\\AccountSwitcher-Warmup-Codex-Backup\",\"N/A\"\n"
    ));
}

const INTERVAL_XML: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByDay>
        <DaysInterval>1</DaysInterval>
      </ScheduleByDay>
      <Repetition>
        <Interval>PT4H</Interval>
        <Duration>P1D</Duration>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
    </CalendarTrigger>
  </Triggers>
  <Actions Context="Author">
    <Exec>
      <Command>"C:\Tools\acct.exe"</Command>
      <Arguments>--json --data-dir "C:\Data Dir" warmup codex --all</Arguments>
    </Exec>
  </Actions>
</Task>"#;

const DAILY_XML: &str = r#"<Task><Triggers><CalendarTrigger>
<StartBoundary>2026-01-01T00:00:00</StartBoundary>
<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>
</CalendarTrigger></Triggers></Task>"#;

const WEEKLY_XML: &str = r#"<Task><Triggers><CalendarTrigger>
<StartBoundary>2026-01-05T09:30:00</StartBoundary>
<ScheduleByWeek><DaysOfWeek><Monday /></DaysOfWeek><WeeksInterval>1</WeeksInterval></ScheduleByWeek>
</CalendarTrigger></Triggers><Actions><Exec>
<Command>C:\Tools\acct.exe</Command>
<Arguments>--json warmup codex alpha beta</Arguments>
</Exec></Actions></Task>"#;

const MONTHLY_XML: &str = r#"<Task><Triggers><CalendarTrigger>
<StartBoundary>2026-01-01T09:30:00</StartBoundary>
<ScheduleByMonth><DaysOfMonth><Day>1</Day></DaysOfMonth><Months><January /></Months></ScheduleByMonth>
</CalendarTrigger></Triggers></Task>"#;

// ---------------------------------------------------------------------------
// Linux systemd user timer
// ---------------------------------------------------------------------------

#[test]
fn systemd_enable_and_status_round_trip() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    register_slot(&paths, "alpha");
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    no_crontab(&runtime);

    let request = WarmupScheduleRequest {
        interval_mins: Some(240),
        accounts: vec!["alpha".into()],
        ..Default::default()
    };
    let data = warmup_enable_with(&paths, request, &runtime).unwrap();
    assert!(data.enabled);
    assert_eq!(data.backend, Some(ScheduleBackend::SystemdUser));
    assert_eq!(data.task_name.as_deref(), Some(SYSTEMD_TIMER));
    assert_eq!(data.interval_mins, Some(240));
    assert_eq!(data.cron, None);
    assert!(!data.all);
    assert_eq!(data.accounts, ["alpha"]);

    let timer = runtime.file_text(TIMER_PATH).expect("timer unit");
    for expected in [
        "[Timer]",
        "OnBootSec=2min",
        "OnUnitActiveSec=240min",
        "Persistent=true",
        "WantedBy=timers.target",
    ] {
        assert!(timer.contains(expected), "missing {expected} in\n{timer}");
    }
    let service = runtime.file_text(SERVICE_PATH).expect("service unit");
    assert!(service.contains("Type=oneshot"));
    let exec = unit_value(&service, "ExecStart").expect("ExecStart");
    let command = split_systemd_command(&exec);
    assert_eq!(
        &command[..command.len() - 1],
        args(&[
            "/usr/local/bin/acct",
            "--json",
            "--data-dir",
            &paths.data_dir.display().to_string(),
            "warmup",
            "codex",
            "alpha",
            "--fleet-tick",
        ])
    );
    assert!(fleet::valid_id(command.last().unwrap()));
    assert!(fleet::gate(&paths, &runtime, command.last().map(String::as_str)).is_ok());

    let systemctl: Vec<Vec<String>> = runtime
        .calls("systemctl")
        .into_iter()
        .map(|call| call.args)
        .collect();
    assert_eq!(
        systemctl,
        vec![
            args(&["--user", "show-environment"]),
            args(&["--user", "daemon-reload"]),
            args(&["--user", "enable", "--now", SYSTEMD_TIMER]),
        ]
    );

    let status = warmup_status_with(&paths, &runtime).unwrap();
    assert!(status.enabled);
    assert_eq!(status.backend, Some(ScheduleBackend::SystemdUser));
    assert_eq!(status.interval_mins, Some(240));
    assert_eq!(status.accounts, ["alpha"]);
    assert!(status
        .command
        .as_deref()
        .unwrap()
        .contains("warmup codex alpha"));
}

#[test]
fn systemd_cron_shapes_map_to_on_calendar() {
    for (cron, calendar) in [
        ("*/15 * * * *", "OnCalendar=*-*-* *:0/15:00"),
        ("5 */2 * * *", "OnCalendar=*-*-* 0/2:05:00"),
        ("30 9 * * *", "OnCalendar=*-*-* 09:30:00"),
        ("30 9 * * 1", "OnCalendar=Mon *-*-* 09:30:00"),
    ] {
        let tmp = tempdir();
        let paths = paths(&tmp);
        let runtime = MockRuntime::linux();
        runtime.allow("systemctl");
        no_crontab(&runtime);
        let request = WarmupScheduleRequest {
            cron: Some(cron.into()),
            all: true,
            ..Default::default()
        };
        let data = warmup_enable_with(&paths, request, &runtime).unwrap();
        assert_eq!(data.cron.as_deref(), Some(cron));
        assert_eq!(data.interval_mins, None);
        let timer = runtime.file_text(TIMER_PATH).expect("timer unit");
        assert!(timer.contains(calendar), "missing {calendar} in\n{timer}");

        let status = warmup_status_with(&paths, &runtime).unwrap();
        assert_eq!(status.cron.as_deref(), Some(cron));
        assert_eq!(status.interval_mins, None);
        assert!(status.all);
    }
}

#[test]
fn calendar_round_trips_supported_cron_shapes() {
    for cron in ["*/15 * * * *", "5 */2 * * *", "30 9 * * *", "30 9 * * 1"] {
        let spec = CronSpec::parse(cron).unwrap();
        let calendar = systemd_calendar(&spec).unwrap();
        assert_eq!(
            calendar_cron(&calendar).as_deref(),
            Some(cron),
            "{calendar}"
        );
    }
}

#[test]
fn timer_parsing_reads_interval_and_calendar() {
    assert_eq!(
        parse_timer("[Timer]\nOnBootSec=2min\nOnUnitActiveSec=240min\nPersistent=true\n"),
        (Some(240), None)
    );
    assert_eq!(
        parse_timer("[Timer]\nOnCalendar=Mon *-*-* 09:30:00\nPersistent=true\n"),
        (None, Some("30 9 * * 1".into()))
    );
    assert_eq!(parse_timer("[Timer]\nPersistent=true\n"), (None, None));
}

#[test]
fn systemd_service_quotes_arguments_with_spaces() {
    let text = systemd_service_text(&args(&[
        "/usr/local/bin/acct",
        "--data-dir",
        "/var/lib/account switcher",
        "warmup",
        "codex",
        "--all",
    ]));
    assert!(text.contains(
        "ExecStart=/usr/local/bin/acct --data-dir \"/var/lib/account switcher\" warmup codex --all\n"
    ));
}

#[test]
fn systemd_enable_warns_when_linger_is_disabled() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let mut runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.linger = Some(false);
    no_crontab(&runtime);
    let data = warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime).unwrap();
    assert!(data.warning.unwrap().contains("linger is disabled"));
}

#[test]
fn complex_cron_falls_back_to_crontab() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.script_success("crontab", &["-l"], "");
    runtime.script_success("crontab", &["-"], "");

    let request = WarmupScheduleRequest {
        cron: Some("0 9 * * 1-5".into()),
        all: true,
        ..Default::default()
    };
    let data = warmup_enable_with(&paths, request, &runtime).unwrap();
    assert_eq!(data.backend, Some(ScheduleBackend::Crontab));
    assert_eq!(data.cron.as_deref(), Some("0 9 * * 1-5"));
    assert!(runtime.file_text(TIMER_PATH).is_none());
    let stdin = runtime.last("crontab").stdin.expect("crontab stdin");
    assert!(stdin.contains("0 9 * * 1-5 '/usr/local/bin/acct'"));
}

// ---------------------------------------------------------------------------
// Linux crontab fallback
// ---------------------------------------------------------------------------

#[test]
fn crontab_enable_preserves_existing_entries_and_round_trips_status() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.mark_unavailable("systemctl");
    runtime.script(
        "crontab",
        &["-l"],
        RunOutput {
            success: true,
            stdout: "MAILTO=ops@example.test\n0 1 * * * '/usr/bin/backup' >/dev/null 2>&1\n".into(),
            ..Default::default()
        },
    );
    runtime.script_success("crontab", &["-"], "");

    let request = WarmupScheduleRequest {
        interval_mins: Some(240),
        all: true,
        ..Default::default()
    };
    let data = warmup_enable_with(&paths, request, &runtime).unwrap();
    assert_eq!(data.backend, Some(ScheduleBackend::Crontab));
    assert_eq!(data.task_name.as_deref(), Some(TASK_NAME));
    assert_eq!(data.interval_mins, Some(240));

    let stdin = runtime.last("crontab").stdin.expect("crontab stdin");
    assert!(stdin.starts_with(
        "MAILTO=ops@example.test\n0 1 * * * '/usr/bin/backup' >/dev/null 2>&1\n# BEGIN AccountSwitcher-Warmup-Codex\n"
    ));
    assert!(stdin.contains("0 */4 * * * '/usr/local/bin/acct' '--json' '--data-dir'"));
    assert!(stdin.contains("'warmup' 'codex' '--all' '--fleet-tick'"));
    let command = data.command.as_deref().unwrap();
    let ticket = split_command(command).last().unwrap().clone();
    assert!(fleet::valid_id(&ticket));
    assert!(stdin.contains(&format!("'{ticket}' >/dev/null 2>&1")));
    assert!(stdin.trim_end().ends_with(CRON_END));

    runtime.script_success("crontab", &["-l"], &stdin);
    let status = warmup_status_with(&paths, &runtime).unwrap();
    assert!(status.enabled);
    assert_eq!(status.backend, Some(ScheduleBackend::Crontab));
    assert_eq!(status.cron.as_deref(), Some("0 */4 * * *"));
    assert_eq!(status.interval_mins, None);
    assert!(status.all);
    assert!(status.command.unwrap().contains("'warmup' 'codex' '--all'"));
}

#[test]
fn crontab_block_replacement_keeps_a_single_block() {
    let first =
        crontab_with_block("MAILTO=a\n", "0 */4 * * * '/bin/acct' warmup codex --all").unwrap();
    let second = crontab_with_block(&first, "0 9 * * * '/bin/acct' warmup codex --all").unwrap();
    assert_eq!(second.matches(CRON_BEGIN).count(), 1);
    assert_eq!(second.matches(CRON_END).count(), 1);
    assert!(second.starts_with("MAILTO=a\n"));
    assert!(!second.contains("0 */4"));
    assert_eq!(
        crontab_block(&second).unwrap(),
        Some("0 9 * * * '/bin/acct' warmup codex --all")
    );

    let (restored, found) = crontab_without_block(&second).unwrap();
    assert!(found);
    assert_eq!(restored, "MAILTO=a\n");
    assert_eq!(crontab_block(&restored).unwrap(), None);
}

#[test]
fn crontab_marker_validation_rejects_asymmetric_blocks() {
    for existing in [
        format!("{CRON_BEGIN}\n0 9 * * * '/bin/acct' warmup codex --all\n"),
        format!("0 9 * * * '/bin/acct' warmup codex --all\n{CRON_END}\n"),
        format!("{CRON_END}\n0 9 * * * '/bin/acct' warmup codex --all\n{CRON_BEGIN}\n"),
        format!("{CRON_BEGIN}\na\n{CRON_END}\n{CRON_BEGIN}\nb\n{CRON_END}\n"),
        format!("{CRON_BEGIN}\na\n{CRON_END}\n{CRON_END}\n"),
    ] {
        let error = crontab_without_block(&existing).unwrap_err();
        assert!(
            matches!(error, CoreError::InvalidConfig(_)),
            "{existing:?}: {error}"
        );
        let error = crontab_with_block(&existing, "0 9 * * * '/bin/acct'").unwrap_err();
        assert!(matches!(error, CoreError::InvalidConfig(_)), "{error}");
        assert!(crontab_block(&existing).is_err());
    }
}

#[test]
fn crontab_status_reports_malformed_blocks_instead_of_rewriting_them() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.mark_unavailable("systemctl");
    runtime.script_success(
        "crontab",
        &["-l"],
        &format!("MAILTO=a\n{CRON_BEGIN}\n0 9 * * * '/bin/acct' warmup codex --all\n"),
    );
    let error = warmup_status_with(&paths, &runtime).unwrap_err();
    assert!(matches!(error, CoreError::InvalidConfig(_)), "{error}");

    let error = warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime).unwrap_err();
    assert!(matches!(error, CoreError::InvalidConfig(_)), "{error}");
    assert!(runtime
        .calls("crontab")
        .iter()
        .all(|call| call.args != ["-"]));
}

#[test]
fn crontab_status_survives_a_malformed_block() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.mark_unavailable("systemctl");
    runtime.script_success(
        "crontab",
        &["-l"],
        "# BEGIN AccountSwitcher-Warmup-Codex\nnot a cron line\n# END AccountSwitcher-Warmup-Codex\n",
    );
    let status = warmup_status_with(&paths, &runtime).unwrap();
    assert!(status.enabled);
    assert_eq!(status.cron, None);
    assert_eq!(status.command.as_deref(), Some("not a cron line"));
}

#[test]
fn crontab_rejects_intervals_it_cannot_express() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.mark_unavailable("systemctl");
    no_crontab(&runtime);
    for mins in [7, 45, 90, 300, 2880] {
        let request = WarmupScheduleRequest {
            interval_mins: Some(mins),
            all: true,
            ..Default::default()
        };
        let error = warmup_enable_with(&paths, request, &runtime).unwrap_err();
        match error {
            CoreError::InvalidArgs(message) => {
                assert!(message.contains("systemd --user"), "{mins}: {message}")
            }
            error => panic!("{mins}: {error}"),
        }
    }
    assert!(runtime
        .calls("crontab")
        .iter()
        .all(|call| call.args != ["-"]));
}

#[test]
fn interval_cron_maps_evenly_spaced_schedules() {
    assert_eq!(interval_cron(1).as_deref(), Some("* * * * *"));
    assert_eq!(interval_cron(15).as_deref(), Some("*/15 * * * *"));
    assert_eq!(interval_cron(30).as_deref(), Some("*/30 * * * *"));
    assert_eq!(interval_cron(60).as_deref(), Some("0 * * * *"));
    assert_eq!(interval_cron(120).as_deref(), Some("0 */2 * * *"));
    assert_eq!(interval_cron(240).as_deref(), Some("0 */4 * * *"));
    assert_eq!(interval_cron(360).as_deref(), Some("0 */6 * * *"));
    assert_eq!(interval_cron(720).as_deref(), Some("0 */12 * * *"));
    assert_eq!(interval_cron(1440).as_deref(), Some("0 0 * * *"));
    assert_eq!(interval_cron(10080).as_deref(), Some("0 0 * * 0"));
    // Cron restarts at every hour and every day, so steps that do not divide
    // 60 minutes or 24 hours would drift or leave gaps.
    for mins in [7, 45, 90, 300, 420, 900, 2880] {
        assert_eq!(interval_cron(mins), None, "{mins}");
    }
}

#[test]
fn linux_enable_requires_a_scheduler() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.mark_unavailable("systemctl");
    runtime.mark_unavailable("crontab");
    let error = warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime).unwrap_err();
    assert!(matches!(error, CoreError::InvalidArgs(_)), "{error}");
}

#[test]
fn linux_disable_removes_units_and_the_crontab_block() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(
        TIMER_PATH,
        "[Timer]\nOnBootSec=2min\nOnUnitActiveSec=240min\n",
    );
    runtime.file(
        SERVICE_PATH,
        "[Service]\nExecStart=/usr/local/bin/acct warmup codex --all\n",
    );
    runtime.script_success(
        "crontab",
        &["-l"],
        "MAILTO=a\n# BEGIN AccountSwitcher-Warmup-Codex\n0 9 * * * '/bin/acct' warmup codex --all\n# END AccountSwitcher-Warmup-Codex\n",
    );
    runtime.script_success("crontab", &["-"], "");

    let data = warmup_disable_with(&paths, &runtime).unwrap();
    assert!(!data.enabled);
    assert_eq!(data.backend, Some(ScheduleBackend::SystemdUser));
    assert!(runtime.file_text(TIMER_PATH).is_none());
    assert!(runtime.file_text(SERVICE_PATH).is_none());

    let stdin = runtime.last("crontab").stdin.expect("crontab stdin");
    assert!(!stdin.contains(CRON_BEGIN));
    assert_eq!(stdin, "MAILTO=a\n");

    let systemctl: Vec<Vec<String>> = runtime
        .calls("systemctl")
        .into_iter()
        .map(|call| call.args)
        .collect();
    assert_eq!(
        systemctl,
        vec![
            // The state is recorded before anything is disabled or deleted.
            args(&["--user", "show-environment"]),
            args(&["--user", "is-enabled", SYSTEMD_TIMER]),
            args(&["--user", "is-active", SYSTEMD_TIMER]),
            args(&["--user", "disable", "--now", SYSTEMD_TIMER]),
            args(&["--user", "daemon-reload"]),
        ]
    );
}

#[test]
fn linux_disable_is_idempotent_when_nothing_is_scheduled() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    no_crontab(&runtime);
    let data = warmup_disable_with(&paths, &runtime).unwrap();
    assert!(!data.enabled);
    assert_eq!(data.backend, Some(ScheduleBackend::SystemdUser));
    assert!(runtime
        .calls("crontab")
        .iter()
        .all(|call| call.args != ["-"]));
}

#[test]
fn linux_disable_propagates_crontab_failures() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.script(
        "crontab",
        &["-l"],
        RunOutput {
            success: false,
            stderr: "crontab: permission denied\n".into(),
            ..Default::default()
        },
    );
    let error = warmup_disable_with(&paths, &runtime).unwrap_err();
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");
}

#[test]
fn crontab_read_distinguishes_a_missing_crontab_from_a_failure() {
    let runtime = MockRuntime::linux();
    runtime.script(
        "crontab",
        &["-l"],
        RunOutput {
            success: true,
            stdout: String::new(),
            ..Default::default()
        },
    );
    assert_eq!(crontab_read(&runtime).unwrap(), None);

    let runtime = MockRuntime::linux();
    no_crontab(&runtime);
    assert_eq!(crontab_read(&runtime).unwrap(), None);

    // A missing binary leaves nothing to preserve.
    let runtime = MockRuntime::linux();
    runtime.mark_unavailable("crontab");
    assert_eq!(crontab_read(&runtime).unwrap(), None);
    assert!(!crontab_available(&runtime).unwrap());

    // A `crontab` that ran and failed is not an empty crontab.
    let runtime = MockRuntime::linux();
    runtime.script(
        "crontab",
        &["-l"],
        RunOutput {
            success: false,
            stderr: "crontab: permission denied\n".into(),
            ..Default::default()
        },
    );
    assert!(matches!(
        crontab_read(&runtime).unwrap_err(),
        CoreError::CommandFailed(_)
    ));
    assert!(crontab_available(&runtime).is_ok_and(|available| available));
}

#[test]
fn crontab_read_propagates_timeouts_and_spawn_failures() {
    let runtime = MockRuntime::linux();
    runtime.fail("crontab", &["-l"], "crontab timed out");
    let error = crontab_read(&runtime).unwrap_err();
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");
    let error = crontab_available(&runtime).unwrap_err();
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");
}

#[test]
fn crontab_that_cannot_be_executed_is_not_read_as_empty() {
    // A binary the OS refuses to start is a failure, never an empty crontab:
    // treating it as missing would let the install overwrite the user's entries.
    let runtime = MockRuntime::linux();
    runtime.mark_unusable("crontab");
    let error = crontab_read(&runtime).unwrap_err();
    assert!(
        matches!(&error, CoreError::Io(error) if error.kind() == std::io::ErrorKind::PermissionDenied),
        "{error}"
    );
    let error = crontab_available(&runtime).unwrap_err();
    assert!(
        matches!(&error, CoreError::Io(error) if error.kind() == std::io::ErrorKind::PermissionDenied),
        "{error}"
    );
}

#[test]
fn real_runtime_keeps_the_os_error_kind_of_an_unstartable_binary() {
    let tmp = tempdir();
    // A path the OS refuses to execute has to stay a permission failure, while
    // a path that does not exist is the only thing reported as `NotFound`.
    let unstartable = tmp.path().join("crontab");
    fs::create_dir(&unstartable).unwrap();
    let error = RealRuntime
        .run(unstartable.to_str().unwrap(), &[], None)
        .unwrap_err();
    assert!(
        matches!(&error, CoreError::Io(error) if error.kind() == std::io::ErrorKind::PermissionDenied),
        "{error}"
    );

    let missing = tmp.path().join("missing-crontab");
    let error = RealRuntime
        .run(missing.to_str().unwrap(), &[], None)
        .unwrap_err();
    assert!(
        matches!(&error, CoreError::Io(error) if error.kind() == std::io::ErrorKind::NotFound),
        "{error}"
    );
}

#[test]
fn scheduler_native_effect_classifies_only_known_reads() {
    use NativeScheduleEffect::*;
    for (program, argv, stdin) in [
        ("systemctl", &["--user", "show", "--all"][..], false),
        ("systemctl", &["--user", "show-environment"][..], false),
        (
            "systemctl",
            &[
                "--user",
                "list-jobs",
                "--no-pager",
                "--no-legend",
                "--plain",
            ][..],
            false,
        ),
        (
            "systemctl",
            &["--user", "is-enabled", SYSTEMD_TIMER][..],
            false,
        ),
        (
            "systemctl",
            &["--user", "is-active", SYSTEMD_TIMER][..],
            false,
        ),
        (
            "schtasks.exe",
            &["/Query", "/TN", TASK_NAME, "/XML"][..],
            false,
        ),
        ("schtasks.exe", &["/Query", "/FO", "CSV", "/NH"][..], false),
        ("crontab", &["-l"][..], false),
    ] {
        assert_eq!(
            native_schedule_effect(program, &args(argv), stdin),
            ReadOnly
        );
    }
    for (program, argv, stdin) in [
        ("systemctl", &["--user", "daemon-reload"][..], false),
        (
            "systemctl",
            &["--user", "enable", "--now", SYSTEMD_TIMER][..],
            false,
        ),
        ("systemctl", &["--user", "enable", SYSTEMD_TIMER][..], false),
        (
            "systemctl",
            &["--user", "disable", "--now", SYSTEMD_TIMER][..],
            false,
        ),
        (
            "systemctl",
            &["--user", "disable", SYSTEMD_TIMER][..],
            false,
        ),
        ("systemctl", &["--user", "start", SYSTEMD_TIMER][..], false),
        ("systemctl", &["--user", "stop", SYSTEMD_TIMER][..], false),
        ("schtasks.exe", &["/Create", "/TN", TASK_NAME][..], false),
        ("schtasks.exe", &["/Delete", "/TN", TASK_NAME][..], false),
        ("crontab", &["-"][..], true),
        ("crontab", &["-l"][..], true),
        ("systemctl", &["--user", "unexpected"][..], false),
        ("systemctl", &["--user", "list-jobs"][..], false),
    ] {
        assert_eq!(
            native_schedule_effect(program, &args(argv), stdin),
            Mutation
        );
    }
}

#[test]
fn scheduler_mutation_timeout_is_uncertain_even_after_client_tree_stops() {
    for with_stdin in [false, true] {
        // This only runs the existing synthetic pipe-holder; no real
        // systemd, native scheduler or crontab invocation takes place.
        let (program, arguments) = pipe_holding_child();
        let mut command = std::process::Command::new(&program);
        command.args(&arguments);
        let start = Instant::now();
        let deadline = start + Duration::from_millis(500);
        let result = if with_stdin {
            RealRuntime.run_with_stdin_within(
                "synthetic scheduler write",
                command,
                "input",
                deadline,
                NativeScheduleEffect::Mutation,
            )
        } else {
            RealRuntime.run_captured_within(
                "synthetic scheduler write",
                command,
                deadline,
                NativeScheduleEffect::Mutation,
            )
        };
        let error = result.unwrap_err();
        assert!(matches!(error, CoreError::RecoveryRequired(_)), "{error}");
        assert!(error.to_string().contains("timed out"), "{error}");
        assert!(
            error.to_string().contains("client tree stopped"),
            "cleanup must actually be verified: {error}"
        );
        assert!(
            error
                .to_string()
                .contains("native scheduler may have changed"),
            "{error}"
        );
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}

#[test]
fn scheduler_mutation_definite_not_started_and_completed_nonzero_keep_original_result() {
    let tmp = tempdir();
    let unavailable = tmp.path().join("synthetic-missing-scheduler");
    let command = std::process::Command::new(unavailable);
    let error = RealRuntime
        .run_captured_within(
            "synthetic scheduler write",
            command,
            Instant::now() + Duration::from_secs(5),
            NativeScheduleEffect::Mutation,
        )
        .unwrap_err();
    assert!(
        matches!(error, CoreError::Io(ref e) if e.kind() == std::io::ErrorKind::NotFound),
        "{error}"
    );
    #[cfg(windows)]
    let command = {
        let mut cmd = std::process::Command::new("cmd.exe");
        cmd.args(["/c", "exit", "/b", "7"]);
        cmd
    };
    #[cfg(unix)]
    let command = {
        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", "exit 7"]);
        cmd
    };
    let output = RealRuntime
        .run_captured_within(
            "synthetic scheduler write",
            command,
            Instant::now() + Duration::from_secs(5),
            NativeScheduleEffect::Mutation,
        )
        .unwrap();
    assert!(!output.success);
}

#[test]
#[allow(clippy::zombie_processes)] // the synthetic wrapper's original child belongs to the owned supervisor/Job
fn scheduler_success_requires_positive_owned_descendant_evidence() {
    const MODE: &str = "LF_SCHEDULE_EXIT_FIXTURE_MODE";
    const ROOT: &str = "LF_SCHEDULE_EXIT_FIXTURE_ROOT";
    const TEST: &str =
        "schedule::tests::scheduler_success_requires_positive_owned_descendant_evidence";
    if let Ok(mode) = std::env::var(MODE) {
        let root = PathBuf::from(std::env::var_os(ROOT).unwrap());
        match mode.as_str() {
            "helper" => {
                fs::write(root.join("started"), b"synthetic helper started").unwrap();
                // The wrapper exits before its own helper exits abnormally.
                // Linux subreaper must observe the adopted helper's status;
                // Windows Job must likewise retain a descendant handle.
                std::thread::sleep(Duration::from_millis(400));
                std::process::exit(7);
            }
            "wrapper" => {
                let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
                cmd.args(["--exact", TEST, "--nocapture"])
                    .env(MODE, "helper")
                    .env(ROOT, &root);
                let _child = cmd.spawn().unwrap();
                let until = Instant::now() + Duration::from_secs(2);
                while !root.join("started").exists() {
                    assert!(Instant::now() < until, "synthetic helper did not start");
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            "root-only" => {}
            _ => panic!("unexpected synthetic mode"),
        }
        return;
    }
    for effect in [
        NativeScheduleEffect::ReadOnly,
        NativeScheduleEffect::Mutation,
    ] {
        let tmp = tempdir();
        let command = |mode| {
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            cmd.args(["--exact", TEST, "--nocapture"])
                .env(MODE, mode)
                .env(ROOT, tmp.path());
            cmd
        };
        let normal = RealRuntime
            .run_captured_within(
                "synthetic scheduler",
                command("root-only"),
                Instant::now() + Duration::from_secs(5),
                effect,
            )
            .unwrap();
        assert!(normal.success);
        let err = RealRuntime
            .run_captured_within(
                "synthetic scheduler",
                command("wrapper"),
                Instant::now() + Duration::from_secs(5),
                effect,
            )
            .unwrap_err();
        assert!(tmp.path().join("started").is_file());
        assert!(
            err.to_string()
                .contains("complete process-tree success was not confirmed"),
            "{err}"
        );
        match effect {
            NativeScheduleEffect::ReadOnly => {
                assert!(matches!(err, CoreError::CommandFailed(_)), "{err}")
            }
            NativeScheduleEffect::Mutation => {
                assert!(matches!(err, CoreError::RecoveryRequired(_)), "{err}")
            }
        }
    }
}

#[test]
fn run_captured_times_out_when_a_grandchild_keeps_the_pipe_open() {
    // A scheduler wrapper that starts the real work in the background exits at
    // once, but the grandchild inherits stdout: the reader then never sees EOF,
    // so only the shared deadline can end the call.
    let (program, arguments) = pipe_holding_child();
    let mut command = std::process::Command::new(&program);
    command.args(&arguments);
    let start = Instant::now();
    let error = RealRuntime
        .run_captured_within(
            &program,
            command,
            start + Duration::from_millis(500),
            NativeScheduleEffect::ReadOnly,
        )
        .unwrap_err();
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");
    assert!(error.to_string().contains("timed out"), "{error}");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "blocked for {:?} past the deadline",
        start.elapsed()
    );
}

#[test]
fn run_with_stdin_times_out_when_a_grandchild_keeps_the_pipe_open() {
    let (program, arguments) = pipe_holding_child();
    let mut command = std::process::Command::new(&program);
    command.args(&arguments);
    let start = Instant::now();
    let error = RealRuntime
        .run_with_stdin_within(
            &program,
            command,
            "input",
            start + Duration::from_millis(500),
            NativeScheduleEffect::ReadOnly,
        )
        .unwrap_err();
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "blocked for {:?} past the deadline",
        start.elapsed()
    );
}

#[cfg(target_os = "linux")]
#[test]
#[allow(clippy::zombie_processes)] // synthetic wrapper intentionally leaves its child to the owned subreaper
fn scheduler_cancellation_reaps_started_detached_pipe_owner() {
    use std::os::unix::process::CommandExt;
    const MODE: &str = "LF_SCHEDULE_TREE_FIXTURE_MODE";
    const ROOT: &str = "LF_SCHEDULE_TREE_FIXTURE_ROOT";
    const TEST: &str = "schedule::tests::scheduler_cancellation_reaps_started_detached_pipe_owner";
    if let Ok(mode) = std::env::var(MODE) {
        let root = PathBuf::from(std::env::var_os(ROOT).unwrap());
        if mode == "helper" {
            fs::write(root.join("ready"), std::process::id().to_string()).unwrap();
            // If the scheduler returned without stopping the helper, this
            // synthetic late mutation would eventually occur.
            std::thread::sleep(Duration::from_secs(8));
            fs::write(root.join("late"), b"unexpected late mutation").unwrap();
        } else {
            assert_eq!(mode, "wrapper");
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            cmd.args(["--exact", TEST, "--nocapture"])
                .env(MODE, "helper")
                .env(ROOT, &root);
            // SAFETY: only this synthetic child detaches from the test PGID.
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let _helper = cmd.spawn().unwrap();
            let until = Instant::now() + Duration::from_secs(1);
            while !root.join("ready").exists() {
                assert!(Instant::now() < until, "synthetic helper did not start");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        return;
    }
    let tmp = tempdir();
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", TEST, "--nocapture"])
        .env(MODE, "wrapper")
        .env(ROOT, tmp.path());
    let start = Instant::now();
    let error = RealRuntime
        .run_captured_within(
            "synthetic scheduler",
            command,
            start + Duration::from_millis(1500),
            NativeScheduleEffect::ReadOnly,
        )
        .unwrap_err();
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");
    assert!(error.to_string().contains("timed out"), "{error}");
    assert!(start.elapsed() < Duration::from_secs(5), "{}", error);
    let pid: u32 = fs::read_to_string(tmp.path().join("ready"))
        .unwrap()
        .parse()
        .unwrap();
    assert!(pid > 1);
    // No signal or process scan in the assertion: the actual synthetic
    // process must have been fully reaped, not merely have closed its pipe.
    assert!(
        matches!(fs::metadata(format!("/proc/{pid}")), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    );
    assert!(!tmp.path().join("late").exists());
}

/// A command that exits immediately while a grandchild keeps its stdout open.
fn pipe_holding_child() -> (String, Vec<String>) {
    #[cfg(windows)]
    {
        (
            "cmd.exe".into(),
            args(&["/c", "start /b ping -n 10 127.0.0.1"]),
        )
    }
    #[cfg(unix)]
    {
        ("sh".into(), args(&["-c", "sleep 10 &"]))
    }
}

#[test]
fn run_with_stdin_reports_a_child_that_never_read_its_input() {
    // A child that exits successfully without draining a payload larger than
    // the pipe buffer leaves the write unfinished: reporting success would
    // claim an input was delivered that the child never read.
    let (program, arguments) = child_that_ignores_stdin();
    let mut command = std::process::Command::new(&program);
    command.args(&arguments);
    let input = "x".repeat(2 * 1024 * 1024);
    let start = Instant::now();
    let error = RealRuntime
        .run_with_stdin_within(
            &program,
            command,
            &input,
            start + Duration::from_secs(20),
            NativeScheduleEffect::ReadOnly,
        )
        .unwrap_err();
    assert!(matches!(error, CoreError::Io(_)), "{error}");
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "blocked for {:?} past the deadline",
        start.elapsed()
    );
}

/// A command that exits with success without reading stdin.
fn child_that_ignores_stdin() -> (String, Vec<String>) {
    #[cfg(windows)]
    {
        ("cmd.exe".into(), args(&["/c", "exit 0"]))
    }
    #[cfg(unix)]
    {
        ("true".into(), Vec::new())
    }
}

#[test]
fn linux_enable_aborts_before_installing_when_the_crontab_cannot_be_read() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.mark_unavailable("systemctl");
    // A permission failure or timeout while reading the crontab must not be
    // mistaken for an empty crontab and overwrite the user's entries.
    for message in ["crontab timed out", "crontab: permission denied"] {
        let runtime = MockRuntime::linux();
        runtime.mark_unavailable("systemctl");
        runtime.fail("crontab", &["-l"], message);
        let error =
            warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime).unwrap_err();
        assert!(matches!(error, CoreError::CommandFailed(_)), "{message}");
        assert!(
            runtime
                .calls("crontab")
                .iter()
                .all(|call| call.args != ["-"]),
            "{message}"
        );
    }
    // A host without `crontab` simply has no backend to install into.
    let runtime = MockRuntime::linux();
    runtime.mark_unavailable("systemctl");
    runtime.mark_unavailable("crontab");
    let error = warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime).unwrap_err();
    assert!(matches!(error, CoreError::InvalidArgs(_)), "{error}");
}

#[cfg(windows)]
#[test]
fn mounted_scheduler_directory_shares_the_lock_and_rejects_a_redirected_lock_file() {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    fs::create_dir(&real).unwrap();
    let mut runtime = MockRuntime::windows();
    runtime.lock_dir = tmp.path().join("mounted");
    crate::vault::junction(&runtime.lock_dir, &real);
    let lock = schedule_lock(&runtime).unwrap();
    assert!(OperationLock::at(&real, "schedule.lock").is_err());
    assert!(warmup_status_with(&paths(&tmp), &runtime).is_err());
    drop(lock);
    let path = real.join("schedule.lock");
    fs::remove_file(&path).unwrap();
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    crate::vault::junction(&path, &outside);
    assert!(schedule_lock(&runtime).is_err());
    assert!(warmup_status_with(&paths(&tmp), &runtime).is_err());
    assert!(runtime.calls("schtasks.exe").is_empty());
}

#[test]
fn schedule_transitions_take_the_schedule_lock() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    no_crontab(&runtime);

    let lock_dir = runtime.lock_dir().unwrap();
    let lock = OperationLock::at(&lock_dir, "schedule.lock").unwrap();
    let error = warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime).unwrap_err();
    assert!(
        matches!(error, CoreError::PreflightBlocked { .. }),
        "{error}"
    );
    let error = warmup_disable_with(&paths, &runtime).unwrap_err();
    assert!(
        matches!(error, CoreError::PreflightBlocked { .. }),
        "{error}"
    );
    assert!(runtime.calls("systemctl").is_empty());
    drop(lock);

    warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime).unwrap();
    assert!(lock_dir.join("schedule.lock").exists());
}

#[test]
fn schedule_lock_is_per_user_not_per_data_dir() {
    let tmp = tempdir();
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    no_crontab(&runtime);

    // Two invocations with different `--data-dir` values still serialize on the
    // one per-user scheduler lock.
    let other = Paths::from_dirs(
        tmp.path().join("home"),
        tmp.path().join("other-data"),
        Some(tmp.path().join("desktop")),
        None,
    );
    let lock_dir = runtime.lock_dir().unwrap();
    let lock = OperationLock::at(&lock_dir, "schedule.lock").unwrap();
    let error = warmup_enable_with(&other, WarmupScheduleRequest::default(), &runtime).unwrap_err();
    assert!(
        matches!(error, CoreError::PreflightBlocked { .. }),
        "{error}"
    );
    assert!(matches!(
        warmup_status_with(&other, &runtime),
        Err(CoreError::PreflightBlocked { .. })
    ));
    assert!(!other.data_dir.join("schedule.lock").exists());
    drop(lock);

    warmup_enable_with(&other, WarmupScheduleRequest::default(), &runtime).unwrap();
    assert!(lock_dir.join("schedule.lock").exists());
}

#[test]
fn scheduler_principal_root_shares_lock_and_identity_across_environment_and_data() {
    let tmp = tempdir();
    for platform in [SchedulePlatform::Windows, SchedulePlatform::Linux] {
        let prefix = tmp.path().join(format!("{platform:?}"));
        let base = prefix.join("os-profile");
        let mut a = MockRuntime::new(platform);
        let mut b = MockRuntime::new(platform);
        let mut independent = MockRuntime::new(platform);
        a.lock_dir = scheduler_root_from_base(&base, platform);
        b.lock_dir = scheduler_root_from_base(&base, platform);
        independent.lock_dir = scheduler_root_from_base(&prefix.join("other-user"), platform);
        a.legacy_lock_dir = Some(a.lock_dir.clone());
        let foreign = scheduler_root_from_base(&prefix.join("shell-profile"), platform);
        b.legacy_lock_dir = Some(foreign.clone());

        let first = Paths::from_dirs(
            base.clone(),
            prefix.join("data-a"),
            None,
            Some(prefix.join("config-a")),
        );
        let second = Paths::from_dirs(
            prefix.join("shell-profile"),
            prefix.join("data-b"),
            None,
            Some(prefix.join("config-b")),
        );
        let lock = schedule_lock(&a).unwrap();
        assert!(schedule_lock(&b).is_err());
        assert!(warmup_status_with(&second, &b).is_err());
        assert!(b.runs.borrow().is_empty());
        assert!(schedule_lock(&independent).is_ok());
        assert_eq!(
            fleet::scheduler_id(&a).unwrap(),
            fleet::scheduler_id(&b).unwrap()
        );
        assert_ne!(
            fleet::scheduler_id(&a).unwrap(),
            fleet::scheduler_id(&independent).unwrap()
        );
        assert!(!foreign.exists());
        assert!(!first.data_dir.exists());
        assert!(!second.data_dir.exists());
        drop(lock);
        assert!(schedule_lock(&b).is_ok());
        match platform {
            SchedulePlatform::Windows => {
                absent_task(&a, &["/Query", "/TN", TASK_NAME, "/XML"]);
                absent_task(&b, &["/Query", "/TN", TASK_NAME, "/XML"]);
            }
            SchedulePlatform::Linux => {
                no_crontab(&a);
                no_crontab(&b);
            }
        }
        let receipt = fleet::configure(&first, "primary", &a)
            .unwrap()
            .fleet
            .unwrap();
        let observed = warmup_status_with(&second, &b).unwrap();
        assert_eq!(observed.fleet, Some(receipt));
        assert!(fleet::status(&independent).unwrap().is_none());
        assert!(!foreign.exists());
    }
}

#[test]
fn actual_scheduler_root_accessor_ignores_shell_home_and_localappdata() {
    // Resolve only the OS profile/root metadata, not the actual task, lock,
    // fleet record or credentials. Never mutate process-wide environment.
    const ROOT: &str = "LOGIN_FERRY_SCHEDULER_ROOT_FIXTURE";
    const PROFILE: &str = "LOGIN_FERRY_SCHEDULER_PROFILE_OVERRIDE_FIXTURE";
    if let Some(root) = std::env::var_os(ROOT) {
        let expected = PathBuf::from(root);
        let altered_profile = std::env::var_os(PROFILE).as_deref() == Some(OsStr::new("yes"));
        match RealRuntime.lock_dir() {
            Ok(actual) => {
                assert_eq!(actual, expected);
                assert_ne!(RealRuntime.legacy_lock_dir().unwrap(), actual);
                println!("scheduler-root: same OS principal");
            }
            Err(CoreError::PreflightBlocked { message, .. })
                if cfg!(windows)
                    && altered_profile
                    && message == "Cannot resolve the OS user profile directory" =>
            {
                // Windows Shell may refuse to resolve its known folder in an
                // artificially inconsistent USERPROFILE. This must fail
                // closed rather than return any environment-derived root.
                println!("scheduler-root: explicit profile-resolution block");
            }
            Err(error) => panic!("Cannot verify the unchanged OS scheduler root: {error}"),
        }
        return;
    }
    let expected = RealRuntime.lock_dir().unwrap();
    let alternate = tempdir();
    for altered_profile in [false, true] {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "schedule::tests::actual_scheduler_root_accessor_ignores_shell_home_and_localappdata",
                "--nocapture",
            ])
            .env(ROOT, &expected)
            .env(PROFILE, if altered_profile { "yes" } else { "no" })
            .env("HOME", alternate.path())
            .env("LOCALAPPDATA", alternate.path());
        if altered_profile {
            command.env("USERPROFILE", alternate.path());
        }
        let output = command.output().unwrap();
        let report = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success()
                && report.contains("running 1 test")
                && report.contains("1 passed"),
            "scheduler-root child (altered USERPROFILE={altered_profile}) status={}\nstdout:\n{report}\nstderr:\n{stderr}",
            output.status
        );
        let same = report.contains("scheduler-root: same OS principal");
        let explicitly_blocked =
            report.contains("scheduler-root: explicit profile-resolution block");
        assert!(
            same || (cfg!(windows) && altered_profile && explicitly_blocked),
            "scheduler-root child did not prove a permitted result:\n{report}\n{stderr}"
        );
    }
}

#[test]
fn foreign_legacy_scheduler_records_are_not_migrated_or_read_as_authority() {
    let tmp = tempdir();
    let mut runtime = MockRuntime::linux();
    runtime.lock_dir = scheduler_root_from_base(&tmp.path().join("principal"), runtime.platform());
    let former = scheduler_root_from_base(&tmp.path().join("alternate-home"), runtime.platform());
    runtime.legacy_lock_dir = Some(former.clone());
    fs::create_dir_all(&former).unwrap();
    // Presence alone is sufficient; no read/parse/copy of an unknown role.
    let record = former.join(fleet::STATE);
    let fixture = b"synthetic old authority";
    fs::write(&record, fixture).unwrap();
    let p = paths(&tmp);
    let id = fleet::scheduler_id(&runtime).unwrap();
    let expected = "earlier warmup scheduler record or lock";
    assert!(warmup_status_with(&p, &runtime)
        .unwrap_err()
        .to_string()
        .contains(expected));
    assert!(
        warmup_enable_with(&p, WarmupScheduleRequest::default(), &runtime)
            .unwrap_err()
            .to_string()
            .contains(expected)
    );
    assert!(warmup_disable_with(&p, &runtime)
        .unwrap_err()
        .to_string()
        .contains(expected));
    assert!(fleet::configure_checked(&p, "primary", &id, None, &runtime)
        .unwrap_err()
        .to_string()
        .contains(expected));
    assert!(fleet::reserve_periodic(
        &p,
        &runtime,
        &[],
        true,
        0,
        &"f".repeat(32),
        chrono::Local::now()
    )
    .unwrap_err()
    .to_string()
    .contains(expected));
    assert!(runtime.runs.borrow().is_empty());
    assert!(!runtime.lock_dir.join(fleet::STATE).exists());
    assert_eq!(fs::read(&record).unwrap(), fixture);
    fs::remove_file(record).unwrap();
    fs::write(former.join("schedule.lock"), b"").unwrap();
    assert!(schedule_lock(&runtime).is_err());
    assert!(runtime.runs.borrow().is_empty());
}

#[test]
fn linux_rejects_foreign_unit_paths_and_nondefault_xdg_without_changing_files() {
    let tmp = tempdir();
    let principal = tmp.path().join("principal");
    let alternate = tmp.path().join("former");
    assert!(verify_linux_config_scope(&principal, Some(&alternate), None).is_ok());
    assert!(verify_linux_config_scope(&principal, None, Some(&principal.join(".config"))).is_ok());
    assert!(
        verify_linux_config_scope(&principal, None, Some(&alternate.join(".other-config")))
            .is_err()
    );
    let foreign = alternate.join(".config/systemd/user");
    fs::create_dir_all(&foreign).unwrap();
    let fixture = foreign.join(SYSTEMD_TIMER);
    fs::write(&fixture, b"synthetic unit").unwrap();
    assert!(verify_linux_config_scope(&principal, Some(&alternate), None).is_err());
    assert_eq!(fs::read(fixture).unwrap(), b"synthetic unit");
    assert!(!principal.exists());
}

#[test]
fn linux_manager_fragment_must_be_the_actual_default_unit_file() {
    let tmp = tempdir();
    let dir = tmp.path().join("systemd/user");
    fs::create_dir_all(&dir).unwrap();
    let runtime = MockRuntime::linux();
    runtime.script_success("systemctl", &["--user", "show-environment"], "");
    let fixture = dir.join(SYSTEMD_TIMER);
    fs::write(&fixture, b"synthetic timer").unwrap();
    let show = |name: &str, output: &str| {
        runtime.script_success(
            "systemctl",
            &[
                "--user",
                "show",
                "--all",
                "--property=LoadState",
                "--property=FragmentPath",
                "--property=DropInPaths",
                name,
            ],
            output,
        );
    };
    let valid_timer = format!(
        "LoadState=loaded\nFragmentPath={}\nDropInPaths=\n",
        fixture.display()
    );
    let absent = "LoadState=not-found\nFragmentPath=\nDropInPaths=\n";
    show(SYSTEMD_TIMER, &valid_timer);
    show(SYSTEMD_SERVICE, absent);
    assert!(verify_linux_manager_scope(&runtime, &dir).is_ok());

    // Even an exact default main fragment is unsafe under an effective drop-in.
    let override_path = dir.join(format!("{SYSTEMD_TIMER}.d/override.conf"));
    let overridden = format!(
        "LoadState=loaded\nFragmentPath={}\nDropInPaths={}\n",
        fixture.display(),
        override_path.display()
    );
    show(SYSTEMD_TIMER, &overridden);
    let error = verify_linux_manager_scope(&runtime, &dir).unwrap_err();
    assert!(error.to_string().contains("drop-in overrides"));
    show(SYSTEMD_TIMER, &valid_timer);
    let service = dir.join(SYSTEMD_SERVICE);
    fs::write(&service, b"synthetic service").unwrap();
    show(
        SYSTEMD_SERVICE,
        &format!(
            "LoadState=loaded\nFragmentPath={}\nDropInPaths={}\n",
            service.display(),
            dir.join(format!("{SYSTEMD_SERVICE}.d/override.conf"))
                .display()
        ),
    );
    assert!(verify_linux_manager_scope(&runtime, &dir).is_err());
    show(SYSTEMD_SERVICE, absent);

    show(
        SYSTEMD_TIMER,
        &format!(
            "LoadState=loaded\nFragmentPath={}\nDropInPaths=\n",
            tmp.path().join("other.timer").display()
        ),
    );
    assert!(verify_linux_manager_scope(&runtime, &dir).is_err());
    show(
        SYSTEMD_TIMER,
        "LoadState=loaded\nFragmentPath=\nDropInPaths=\n",
    );
    assert!(verify_linux_manager_scope(&runtime, &dir).is_err());
    show(
        SYSTEMD_TIMER,
        "LoadState=not-found\nFragmentPath=\nDropInPaths=\nLoadState=loaded\n",
    );
    assert!(verify_linux_manager_scope(&runtime, &dir).is_err());
    // Unknown/missing or duplicated drop-in evidence cannot prove a clean unit.
    show(SYSTEMD_TIMER, "LoadState=not-found\nFragmentPath=\n");
    assert!(verify_linux_manager_scope(&runtime, &dir).is_err());
    show(
        SYSTEMD_TIMER,
        "LoadState=not-found\nFragmentPath=\nDropInPaths=\nDropInPaths=\n",
    );
    assert!(verify_linux_manager_scope(&runtime, &dir).is_err());
    assert_eq!(fs::read(fixture).unwrap(), b"synthetic timer");
    assert!(runtime
        .events()
        .iter()
        .all(|event| !event.starts_with("write ") && !event.starts_with("remove ")));
}

#[test]
fn crontab_status_reports_read_failures_instead_of_an_empty_crontab() {
    let tmp = tempdir();
    let runtime = MockRuntime::linux();
    runtime.mark_unavailable("systemctl");
    runtime.script(
        "crontab",
        &["-l"],
        RunOutput {
            success: false,
            stderr: "crontab: permission denied\n".into(),
            ..Default::default()
        },
    );
    let error = warmup_status_with(&paths(&tmp), &runtime).unwrap_err();
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");
}

#[test]
fn linux_enable_installs_the_new_backend_before_removing_the_old_one() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.script(
        "crontab",
        &["-l"],
        RunOutput {
            success: true,
            stdout: format!(
                "MAILTO=a\n{CRON_BEGIN}\n0 9 * * * '/bin/acct' warmup codex --all\n{CRON_END}\n"
            ),
            ..Default::default()
        },
    );
    runtime.script_success("crontab", &["-"], "");

    warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime).unwrap();
    let stdin = runtime.last("crontab").stdin.expect("crontab stdin");
    assert_eq!(stdin, "MAILTO=a\n");
    let programs: Vec<String> = runtime
        .runs
        .borrow()
        .iter()
        .map(|call| call.program.clone())
        .collect();
    let enable = programs
        .iter()
        .position(|program| program == "systemctl")
        .expect("systemd enable");
    let cleanup = programs
        .iter()
        .position(|program| program == "crontab")
        .expect("crontab cleanup");
    assert!(enable < cleanup, "{programs:?}");
}

#[test]
fn linux_enable_keeps_the_previous_schedule_when_the_new_backend_fails() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    // The systemd timer cannot be enabled, so the crontab block must survive.
    runtime.script(
        "systemctl",
        &["--user", "enable", "--now", SYSTEMD_TIMER],
        RunOutput {
            success: false,
            ..Default::default()
        },
    );
    runtime.script_success(
        "crontab",
        &["-l"],
        &format!("{CRON_BEGIN}\n0 9 * * * '/bin/acct' warmup codex --all\n{CRON_END}\n"),
    );

    let error = warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime).unwrap_err();
    assert_native_recovery_pending(
        &runtime,
        error,
        "enable",
        "Could not enable the systemd user timer",
    );
    assert!(runtime
        .calls("crontab")
        .iter()
        .all(|call| call.args != ["-"]));
}

#[test]
fn crontab_enable_removes_leftover_systemd_units() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(TIMER_PATH, "[Timer]\nOnCalendar=*-*-* 09:30:00\n");
    runtime.file(SERVICE_PATH, "[Service]\nExecStart=/bin/acct\n");
    no_crontab(&runtime);
    runtime.script_success("crontab", &["-"], "");

    let request = WarmupScheduleRequest {
        cron: Some("0 9 * * 1-5".into()),
        all: true,
        ..Default::default()
    };
    let data = warmup_enable_with(&paths, request, &runtime).unwrap();
    assert_eq!(data.backend, Some(ScheduleBackend::Crontab));
    assert!(runtime.file_text(TIMER_PATH).is_none());
    assert!(runtime.file_text(SERVICE_PATH).is_none());
    assert!(runtime
        .calls("systemctl")
        .iter()
        .any(|call| call.args == args(&["--user", "disable", "--now", SYSTEMD_TIMER])));
}

#[test]
fn crontab_enable_failure_keeps_the_systemd_units() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(TIMER_PATH, "[Timer]\nOnCalendar=*-*-* 09:30:00\n");
    runtime.file(SERVICE_PATH, "[Service]\nExecStart=/bin/acct\n");
    no_crontab(&runtime);
    runtime.script(
        "crontab",
        &["-"],
        RunOutput {
            success: false,
            ..Default::default()
        },
    );

    let request = WarmupScheduleRequest {
        cron: Some("0 9 * * 1-5".into()),
        all: true,
        ..Default::default()
    };
    let error = warmup_enable_with(&paths, request, &runtime).unwrap_err();
    assert_native_recovery_pending(&runtime, error, "enable", "Could not update the crontab");
    assert!(runtime.file_text(TIMER_PATH).is_some());
    assert!(runtime.file_text(SERVICE_PATH).is_some());
}

#[test]
fn systemd_cleanup_failure_rolls_back_the_new_systemd_units() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.script_success(
        "crontab",
        &["-l"],
        &format!("MAILTO=a\n{CRON_BEGIN}\n0 9 * * * '/bin/acct' warmup codex --all\n{CRON_END}\n"),
    );
    runtime.script(
        "crontab",
        &["-"],
        RunOutput {
            success: false,
            ..Default::default()
        },
    );

    let error = warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime).unwrap_err();
    assert_native_recovery_pending(&runtime, error, "enable", "Could not update the crontab");
    // The newly written systemd files are removed; this alone does not establish
    // the effective scheduler state.
    assert!(runtime.file_text(TIMER_PATH).is_none());
    assert!(runtime.file_text(SERVICE_PATH).is_none());
}

#[test]
fn systemd_cleanup_failure_rolls_back_the_new_crontab_block() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(TIMER_PATH, "[Timer]\nOnCalendar=*-*-* 09:30:00\n");
    runtime.file(SERVICE_PATH, "[Service]\nExecStart=/bin/acct\n");
    runtime.script_success("crontab", &["-l"], "MAILTO=a\n");
    runtime.script_success("crontab", &["-"], "");
    // The timer cannot be disabled and systemd still reports it as loaded.
    runtime.script(
        "systemctl",
        &["--user", "disable", "--now", SYSTEMD_TIMER],
        RunOutput {
            success: false,
            stderr: "Failed to disable unit: Access denied\n".into(),
            ..Default::default()
        },
    );
    runtime.script_success(
        "systemctl",
        &["--user", "show", "--property=LoadState", SYSTEMD_TIMER],
        "LoadState=loaded\n",
    );

    // A day-of-month cron cannot be expressed by the systemd backend.
    let request = WarmupScheduleRequest {
        cron: Some("0 9 1 * *".into()),
        all: true,
        ..Default::default()
    };
    let error = warmup_enable_with(&paths, request, &runtime).unwrap_err();
    assert_native_recovery_pending(
        &runtime,
        error,
        "enable",
        "Could not disable the systemd user timer",
    );

    // The freshly installed block is rolled back to the previous crontab.
    let writes: Vec<RunCall> = runtime
        .calls("crontab")
        .into_iter()
        .filter(|call| call.args == ["-"])
        .collect();
    assert_eq!(writes.len(), 2, "{writes:?}");
    assert_eq!(
        writes[0]
            .stdin
            .as_deref()
            .unwrap()
            .matches(CRON_BEGIN)
            .count(),
        1
    );
    assert_eq!(writes[1].stdin.as_deref(), Some("MAILTO=a\n"));
}

#[test]
fn systemd_cleanup_failure_restores_the_previous_systemd_units() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(TIMER_PATH, TIMER_TEXT);
    runtime.file(SERVICE_PATH, SERVICE_TEXT);
    running_timer(&runtime);
    runtime.script_success(
        "crontab",
        &["-l"],
        &format!("MAILTO=a\n{CRON_BEGIN}\n0 9 * * * '/bin/acct' warmup codex --all\n{CRON_END}\n"),
    );
    runtime.script(
        "crontab",
        &["-"],
        RunOutput {
            success: false,
            ..Default::default()
        },
    );

    let error = warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime).unwrap_err();
    assert_native_recovery_pending(&runtime, error, "enable", "Could not update the crontab");
    // The install is rolled back to the timer that was running before it.
    assert_eq!(
        runtime.file_text(TIMER_PATH).as_deref(),
        Some("[Timer]\nOnCalendar=*-*-* 09:30:00\n")
    );
    assert_eq!(
        runtime.file_text(SERVICE_PATH).as_deref(),
        Some("[Service]\nExecStart=/bin/acct-old\n")
    );
    assert!(runtime
        .calls("systemctl")
        .iter()
        .any(|call| call.args == args(&["--user", "enable", "--now", SYSTEMD_TIMER])));
}

#[test]
fn systemd_install_failure_restores_the_previous_systemd_units() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(TIMER_PATH, TIMER_TEXT);
    runtime.file(SERVICE_PATH, SERVICE_TEXT);
    running_timer(&runtime);
    runtime.script_success("crontab", &["-l"], "MAILTO=a\n");
    // The install cannot enable the new timer; the rollback enable succeeds.
    runtime.script_sequence(
        "systemctl",
        &["--user", "enable", "--now", SYSTEMD_TIMER],
        vec![
            RunOutput {
                success: false,
                ..Default::default()
            },
            RunOutput {
                success: true,
                ..Default::default()
            },
        ],
    );

    let error = warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime).unwrap_err();
    assert_native_recovery_pending(
        &runtime,
        error,
        "enable",
        "Could not enable the systemd user timer",
    );
    // The overwritten unit files are put back, and the crontab is untouched.
    assert_eq!(
        runtime.file_text(TIMER_PATH).as_deref(),
        Some("[Timer]\nOnCalendar=*-*-* 09:30:00\n")
    );
    assert_eq!(
        runtime.file_text(SERVICE_PATH).as_deref(),
        Some("[Service]\nExecStart=/bin/acct-old\n")
    );
    assert!(runtime
        .calls("crontab")
        .iter()
        .all(|call| call.args != ["-"]));
}

#[test]
fn uncertain_scheduler_replacement_does_not_run_native_rollback_or_rearm() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.mark_unavailable("crontab");
    let old = warmup_enable_with(
        &paths,
        WarmupScheduleRequest {
            after_reset: true,
            all: true,
            jitter_mins: 10,
            ..Default::default()
        },
        &runtime,
    )
    .unwrap();
    let command = split_systemd_command(old.command.as_deref().unwrap());
    let ticket = command.last().unwrap();
    assert!(fleet::gate(&paths, &runtime, Some(ticket)).is_ok());
    running_timer(&runtime);
    let before = runtime.calls("systemctl").len();
    let previous = runtime.file_text(SERVICE_PATH).unwrap();
    runtime.fail_recovery(
        "systemctl",
        &["--user", "enable", "--now", SYSTEMD_TIMER],
        "synthetic timeout, cleanup unconfirmed",
    );
    let error = warmup_enable_with(
        &paths,
        WarmupScheduleRequest {
            after_reset: true,
            all: true,
            jitter_mins: 20,
            ..Default::default()
        },
        &runtime,
    )
    .unwrap_err();
    assert!(matches!(error, CoreError::RecoveryRequired(_)), "{error}");
    assert!(
        !error.to_string().contains("previous reset schedule"),
        "{error}"
    );
    assert_eq!(
        runtime.last("systemctl").args,
        args(&["--user", "enable", "--now", SYSTEMD_TIMER])
    );
    assert_eq!(
        runtime.calls("systemctl")[before..]
            .iter()
            .filter(|call| call.args == args(&["--user", "enable", "--now", SYSTEMD_TIMER]))
            .count(),
        1
    );
    assert_ne!(
        runtime.file_text(SERVICE_PATH).as_deref(),
        Some(previous.as_str())
    );
    assert!(fleet::gate(&paths, &runtime, Some(ticket)).is_err());
    let reset_ledger: serde_json::Value = serde_json::from_slice(
        &fs::read(paths.data_dir.join("codex-reset-warmup-v1.json")).unwrap(),
    )
    .unwrap();
    assert!(reset_ledger
        .get("mode")
        .is_none_or(serde_json::Value::is_null));
}

#[test]
fn uncertain_scheduler_disable_revokes_old_dispatch_without_native_rollback() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.mark_unavailable("crontab");
    let old = warmup_enable_with(
        &paths,
        WarmupScheduleRequest {
            after_reset: true,
            all: true,
            ..Default::default()
        },
        &runtime,
    )
    .unwrap();
    let command = split_systemd_command(old.command.as_deref().unwrap());
    let ticket = command.last().unwrap();
    assert!(fleet::gate(&paths, &runtime, Some(ticket)).is_ok());
    running_timer(&runtime);
    runtime.fail_recovery(
        "systemctl",
        &["--user", "disable", "--now", SYSTEMD_TIMER],
        "synthetic timeout, cleanup unconfirmed",
    );
    let error = warmup_disable_with(&paths, &runtime).unwrap_err();
    assert!(matches!(error, CoreError::RecoveryRequired(_)), "{error}");
    assert_eq!(
        runtime.last("systemctl").args,
        args(&["--user", "disable", "--now", SYSTEMD_TIMER])
    );
    assert!(fleet::gate(&paths, &runtime, Some(ticket)).is_err());
    let reset_ledger: serde_json::Value = serde_json::from_slice(
        &fs::read(paths.data_dir.join("codex-reset-warmup-v1.json")).unwrap(),
    )
    .unwrap();
    assert!(reset_ledger
        .get("mode")
        .is_none_or(serde_json::Value::is_null));
}

#[test]
fn unknown_rollback_result_is_not_downgraded_to_command_failure() {
    let before = CoreError::RecoveryRequired("synthetic cleanup unknown".into());
    assert!(matches!(
        report_rollback(before, || panic!(
            "must not issue rollback when original tree is unknown"
        )),
        CoreError::RecoveryRequired(_)
    ));
    let error = report_rollback(
        CoreError::CommandFailed("synthetic command failure".into()),
        || {
            Err(CoreError::RecoveryRequired(
                "synthetic rollback cleanup unknown".into(),
            ))
        },
    );
    assert!(matches!(error, CoreError::RecoveryRequired(_)), "{error}");
}

#[test]
fn systemd_cleanup_failure_reports_a_failed_rollback() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.script_success(
        "crontab",
        &["-l"],
        &format!("{CRON_BEGIN}\n0 9 * * * '/bin/acct' warmup codex --all\n{CRON_END}\n"),
    );
    runtime.script(
        "crontab",
        &["-"],
        RunOutput {
            success: false,
            ..Default::default()
        },
    );
    // The rollback cannot drop the fresh timer either, so both failures surface.
    runtime.script(
        "systemctl",
        &["--user", "disable", "--now", SYSTEMD_TIMER],
        RunOutput {
            success: false,
            stderr: "Failed to disable unit: Access denied\n".into(),
            ..Default::default()
        },
    );
    runtime.script_success(
        "systemctl",
        &["--user", "show", "--property=LoadState", SYSTEMD_TIMER],
        "LoadState=loaded\n",
    );

    let error = warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime).unwrap_err();
    let message = error.to_string();
    assert!(
        message.contains("Could not update the crontab"),
        "{message}"
    );
    assert!(message.contains("rollback failed"), "{message}");
    assert!(
        message.contains("Could not disable the systemd user timer"),
        "{message}"
    );
}

#[test]
fn systemd_cleanup_failure_restores_the_units_and_the_crontab() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(TIMER_PATH, "[Timer]\nOnCalendar=*-*-* 09:30:00\n");
    runtime.file(SERVICE_PATH, "[Service]\nExecStart=/bin/acct\n");
    runtime.script_success("crontab", &["-l"], "MAILTO=a\n");
    runtime.script_success("crontab", &["-"], "");
    runtime.script(
        "systemctl",
        &["--user", "daemon-reload"],
        RunOutput {
            success: false,
            stderr: "Failed to reload daemon: Access denied\n".into(),
            ..Default::default()
        },
    );

    // A day-of-month cron is installed through crontab, so the leftover systemd
    // timer is removed afterwards; that removal cannot be confirmed.
    let request = WarmupScheduleRequest {
        cron: Some("0 9 1 * *".into()),
        all: true,
        ..Default::default()
    };
    let error = warmup_enable_with(&paths, request, &runtime).unwrap_err();
    assert_native_recovery_pending(
        &runtime,
        error,
        "enable",
        "Could not reload systemd user units",
    );

    // The removed unit files are put back, and the previous crontab is restored.
    assert_eq!(
        runtime.file_text(TIMER_PATH).as_deref(),
        Some("[Timer]\nOnCalendar=*-*-* 09:30:00\n")
    );
    assert_eq!(
        runtime.file_text(SERVICE_PATH).as_deref(),
        Some("[Service]\nExecStart=/bin/acct\n")
    );
    let writes: Vec<RunCall> = runtime
        .calls("crontab")
        .into_iter()
        .filter(|call| call.args == ["-"])
        .collect();
    assert_eq!(writes.len(), 2, "{writes:?}");
    assert_eq!(writes[1].stdin.as_deref(), Some("MAILTO=a\n"));
}

#[test]
fn crontab_cleanup_failure_reports_a_failed_restore() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(TIMER_PATH, "[Timer]\nOnCalendar=*-*-* 09:30:00\n");
    runtime.file(SERVICE_PATH, "[Service]\nExecStart=/bin/acct\n");
    runtime.script_success("crontab", &["-l"], "MAILTO=a\n");
    // The install succeeds, the rollback write cannot be confirmed.
    runtime.script_sequence(
        "crontab",
        &["-"],
        vec![
            RunOutput {
                success: true,
                ..Default::default()
            },
            RunOutput {
                success: false,
                ..Default::default()
            },
        ],
    );
    runtime.script(
        "systemctl",
        &["--user", "daemon-reload"],
        RunOutput {
            success: false,
            stderr: "Failed to reload daemon: Access denied\n".into(),
            ..Default::default()
        },
    );

    let request = WarmupScheduleRequest {
        cron: Some("0 9 1 * *".into()),
        all: true,
        ..Default::default()
    };
    let error = warmup_enable_with(&paths, request, &runtime).unwrap_err();
    let message = error.to_string();
    assert!(
        message.contains("Could not reload systemd user units"),
        "{message}"
    );
    assert!(message.contains("rollback failed"), "{message}");
    assert!(
        message.contains("Could not update the crontab"),
        "{message}"
    );
}

#[test]
fn systemd_remove_ignores_a_disable_failure_for_an_unloaded_unit() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(TIMER_PATH, "[Timer]\nOnCalendar=*-*-* 09:30:00\n");
    runtime.file(SERVICE_PATH, "[Service]\nExecStart=/bin/acct\n");
    runtime.script(
        "systemctl",
        &["--user", "disable", "--now", SYSTEMD_TIMER],
        RunOutput {
            success: false,
            stderr: "Failed to disable unit: Unit acct-warmup-codex.timer not loaded.\n".into(),
            ..Default::default()
        },
    );
    no_crontab(&runtime);

    let data = warmup_disable_with(&paths, &runtime).unwrap();
    assert!(!data.enabled);
    assert!(runtime.file_text(TIMER_PATH).is_none());
    assert!(runtime.file_text(SERVICE_PATH).is_none());
}

#[test]
fn systemd_remove_confirms_an_unloaded_unit_through_load_state() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(TIMER_PATH, "[Timer]\nOnCalendar=*-*-* 09:30:00\n");
    runtime.file(SERVICE_PATH, "[Service]\nExecStart=/bin/acct\n");
    // A localized disable failure, so the state has to come from systemd itself.
    runtime.script(
        "systemctl",
        &["--user", "disable", "--now", SYSTEMD_TIMER],
        RunOutput {
            success: false,
            stderr: "FEHLER: Die Unit konnte nicht deaktiviert werden.\n".into(),
            ..Default::default()
        },
    );
    runtime.script_success(
        "systemctl",
        &["--user", "show", "--property=LoadState", SYSTEMD_TIMER],
        "LoadState=not-found\n",
    );
    no_crontab(&runtime);

    let data = warmup_disable_with(&paths, &runtime).unwrap();
    assert!(!data.enabled);
    assert!(runtime.file_text(TIMER_PATH).is_none());
    assert!(runtime
        .calls("systemctl")
        .iter()
        .any(|call| call.args == args(&["--user", "show", "--property=LoadState", SYSTEMD_TIMER])));
}

#[test]
fn systemd_remove_propagates_a_real_disable_failure() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(TIMER_PATH, "[Timer]\nOnCalendar=*-*-* 09:30:00\n");
    runtime.file(SERVICE_PATH, "[Service]\nExecStart=/bin/acct\n");
    runtime.script(
        "systemctl",
        &["--user", "disable", "--now", SYSTEMD_TIMER],
        RunOutput {
            success: false,
            stderr: "Failed to disable unit: Access denied\n".into(),
            ..Default::default()
        },
    );
    runtime.script_success(
        "systemctl",
        &["--user", "show", "--property=LoadState", SYSTEMD_TIMER],
        "LoadState=loaded\n",
    );
    no_crontab(&runtime);

    let error = warmup_disable_with(&paths, &runtime).unwrap_err();
    assert_native_recovery_pending(
        &runtime,
        error,
        "disable",
        "Could not disable the systemd user timer",
    );
    assert!(runtime.file_text(TIMER_PATH).is_some());
    assert!(runtime.file_text(SERVICE_PATH).is_some());
}

#[test]
fn systemd_remove_propagates_a_daemon_reload_failure() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(TIMER_PATH, "[Timer]\nOnCalendar=*-*-* 09:30:00\n");
    runtime.file(SERVICE_PATH, "[Service]\nExecStart=/bin/acct\n");
    runtime.script(
        "systemctl",
        &["--user", "daemon-reload"],
        RunOutput {
            success: false,
            stderr: "Failed to reload daemon: Access denied\n".into(),
            ..Default::default()
        },
    );
    no_crontab(&runtime);

    let error = warmup_disable_with(&paths, &runtime).unwrap_err();
    assert_native_recovery_pending(
        &runtime,
        error,
        "disable",
        "Could not reload systemd user units",
    );
}

#[test]
fn systemd_probe_distinguishes_an_absent_manager_from_a_failure() {
    // An uninstalled binary is the only spawn failure that means "no systemd".
    let runtime = MockRuntime::linux();
    runtime.mark_unavailable("systemctl");
    assert!(!systemd_probe(&runtime).unwrap());

    // systemd reports a missing user bus through these untranslated messages,
    // including a session that never exported a bus address at all.
    for message in [
        "Failed to connect to bus: No medium found\n",
        "Failed to connect to bus: No such file or directory\n",
        "System has not been booted with systemd as init system (PID 1).\n",
        "Failed to connect to bus: $DBUS_SESSION_BUS_ADDRESS and $XDG_RUNTIME_DIR not set\n",
        "Failed to connect to bus: $XDG_RUNTIME_DIR and $DBUS_SESSION_BUS_ADDRESS not set\n",
    ] {
        let runtime = MockRuntime::linux();
        runtime.script(
            "systemctl",
            &["--user", "show-environment"],
            RunOutput {
                success: false,
                stderr: message.into(),
                ..Default::default()
            },
        );
        assert!(!systemd_probe(&runtime).unwrap(), "{message}");
    }

    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    assert!(systemd_probe(&runtime).unwrap());

    // A probe that cannot answer is a failure, never "no systemd": reading it
    // as absent would let the cleanup delete a timer that is still running.
    let runtime = MockRuntime::linux();
    runtime.fail(
        "systemctl",
        &["--user", "show-environment"],
        "systemctl timed out",
    );
    assert!(matches!(
        systemd_probe(&runtime).unwrap_err(),
        CoreError::CommandFailed(_)
    ));

    let runtime = MockRuntime::linux();
    runtime.script(
        "systemctl",
        &["--user", "show-environment"],
        RunOutput {
            success: false,
            stderr: "Failed to dump environment: Access denied\n".into(),
            ..Default::default()
        },
    );
    assert!(matches!(
        systemd_probe(&runtime).unwrap_err(),
        CoreError::CommandFailed(_)
    ));
}

#[test]
fn restoring_a_stopped_timer_keeps_it_stopped() {
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(TIMER_PATH, TIMER_TEXT);
    runtime.file(SERVICE_PATH, SERVICE_TEXT);
    stopped_timer(&runtime);

    let previous = UnitSnapshot::read(&runtime).unwrap();
    assert!(!previous.was_enabled);
    assert!(!previous.was_active);

    runtime.runs.borrow_mut().clear();
    previous.restore(&runtime).unwrap();

    assert_eq!(runtime.file_text(TIMER_PATH).as_deref(), Some(TIMER_TEXT));
    assert_eq!(
        runtime.file_text(SERVICE_PATH).as_deref(),
        Some(SERVICE_TEXT)
    );
    let systemctl: Vec<Vec<String>> = runtime
        .calls("systemctl")
        .into_iter()
        .map(|call| call.args)
        .collect();
    assert_eq!(
        systemctl,
        vec![
            args(&["--user", "daemon-reload"]),
            args(&["--user", "disable", SYSTEMD_TIMER]),
            args(&["--user", "stop", SYSTEMD_TIMER]),
        ],
        "a timer that was off before must be disabled and stopped, never enabled or started"
    );
}

#[test]
fn rollback_of_a_stopped_timer_does_not_enable_it() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(TIMER_PATH, TIMER_TEXT);
    runtime.file(SERVICE_PATH, SERVICE_TEXT);
    stopped_timer(&runtime);
    runtime.script_success(
        "crontab",
        &["-l"],
        &format!("{CRON_BEGIN}\n0 9 * * * '/bin/acct' warmup codex --all\n{CRON_END}\n"),
    );
    // The cleanup cannot rewrite the crontab, so the install is rolled back.
    runtime.script(
        "crontab",
        &["-"],
        RunOutput {
            success: false,
            ..Default::default()
        },
    );

    let error = warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime).unwrap_err();
    assert_native_recovery_pending(&runtime, error, "enable", "Could not update the crontab");

    // The overwritten units are put back, and the rollback undoes the
    // activation the failed install performed.
    assert_eq!(runtime.file_text(TIMER_PATH).as_deref(), Some(TIMER_TEXT));
    assert_eq!(
        runtime.file_text(SERVICE_PATH).as_deref(),
        Some(SERVICE_TEXT)
    );
    let systemctl: Vec<Vec<String>> = runtime
        .calls("systemctl")
        .into_iter()
        .map(|call| call.args)
        .collect();
    assert!(
        systemctl.contains(&args(&["--user", "enable", "--now", SYSTEMD_TIMER])),
        "{systemctl:?}"
    );
    assert!(
        systemctl.contains(&args(&["--user", "disable", SYSTEMD_TIMER])),
        "the rollback must disable the timer the install enabled: {systemctl:?}"
    );
    assert!(
        systemctl.contains(&args(&["--user", "stop", SYSTEMD_TIMER])),
        "the rollback must stop the timer the install started: {systemctl:?}"
    );
    assert!(
        systemctl
            .iter()
            .all(|args| !args.iter().any(|arg| arg == "start")),
        "a timer that was off before must never be started: {systemctl:?}"
    );
}

/// Install a timer through systemd and fail the crontab cleanup, so the
/// install is rolled back onto the state the given scripts describe.
fn rollback_after_a_failed_crontab_cleanup(
    enabled: RunOutput,
    active: RunOutput,
) -> Vec<Vec<String>> {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(TIMER_PATH, TIMER_TEXT);
    runtime.file(SERVICE_PATH, SERVICE_TEXT);
    runtime.script(
        "systemctl",
        &["--user", "is-enabled", SYSTEMD_TIMER],
        enabled,
    );
    runtime.script("systemctl", &["--user", "is-active", SYSTEMD_TIMER], active);
    runtime.script_success(
        "crontab",
        &["-l"],
        &format!("{CRON_BEGIN}\n0 9 * * * '/bin/acct' warmup codex --all\n{CRON_END}\n"),
    );
    // The cleanup cannot rewrite the crontab, so the install is rolled back.
    runtime.script(
        "crontab",
        &["-"],
        RunOutput {
            success: false,
            ..Default::default()
        },
    );

    let error = warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime).unwrap_err();
    assert_native_recovery_pending(&runtime, error, "enable", "Could not update the crontab");
    assert_eq!(runtime.file_text(TIMER_PATH).as_deref(), Some(TIMER_TEXT));
    assert_eq!(
        runtime.file_text(SERVICE_PATH).as_deref(),
        Some(SERVICE_TEXT)
    );
    runtime
        .calls("systemctl")
        .into_iter()
        .map(|call| call.args)
        .collect()
}

#[test]
fn rollback_of_an_enabled_but_stopped_timer_enables_and_stops_it() {
    // The install ran `enable --now`, so restoring an enabled-but-stopped timer
    // has to enable it again and then stop the run it started.
    let systemctl = rollback_after_a_failed_crontab_cleanup(
        RunOutput {
            success: true,
            stdout: "enabled\n".into(),
            ..Default::default()
        },
        RunOutput {
            success: false,
            stdout: "inactive\n".into(),
            ..Default::default()
        },
    );
    assert_eq!(
        systemctl[systemctl.len() - 2..],
        [
            args(&["--user", "enable", SYSTEMD_TIMER]),
            args(&["--user", "stop", SYSTEMD_TIMER]),
        ],
        "{systemctl:?}"
    );
}

#[test]
fn rollback_of_a_running_but_disabled_timer_disables_and_starts_it() {
    // The install enabled a timer that was only running, so the rollback has to
    // disable it again and put the run back.
    let systemctl = rollback_after_a_failed_crontab_cleanup(
        RunOutput {
            success: false,
            stdout: "disabled\n".into(),
            ..Default::default()
        },
        RunOutput {
            success: true,
            stdout: "active\n".into(),
            ..Default::default()
        },
    );
    assert_eq!(
        systemctl[systemctl.len() - 2..],
        [
            args(&["--user", "disable", SYSTEMD_TIMER]),
            args(&["--user", "start", SYSTEMD_TIMER]),
        ],
        "{systemctl:?}"
    );
}

#[test]
fn rollback_of_a_service_only_snapshot_stops_the_new_timer_before_removing_it() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    // A previous install left its service behind without a timer unit, so the
    // snapshot has no timer file and no recorded timer state.
    runtime.file(SERVICE_PATH, SERVICE_TEXT);
    stopped_timer(&runtime);
    runtime.script_success(
        "crontab",
        &["-l"],
        &format!("{CRON_BEGIN}\n0 9 * * * '/bin/acct' warmup codex --all\n{CRON_END}\n"),
    );
    // The cleanup cannot rewrite the crontab, so the install is rolled back.
    runtime.script(
        "crontab",
        &["-"],
        RunOutput {
            success: false,
            ..Default::default()
        },
    );

    let error = warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime).unwrap_err();
    assert_native_recovery_pending(&runtime, error, "enable", "Could not update the crontab");

    // The timer the failed install activated is switched off while its unit
    // file still exists, before the rollback drops the file and reloads.
    let events = runtime.events();
    // The mock records paths in the host's own separator, so the removal is
    // matched by its unit file name.
    let position = |predicate: fn(&str) -> bool| {
        events
            .iter()
            .map(String::as_str)
            .position(predicate)
            .unwrap_or_else(|| panic!("missing event in {events:?}"))
    };
    let disable = position(|event| event == format!("systemctl --user disable {SYSTEMD_TIMER}"));
    let stop = position(|event| event == format!("systemctl --user stop {SYSTEMD_TIMER}"));
    let removed = position(|event| event.starts_with("remove ") && event.ends_with(SYSTEMD_TIMER));
    let reload = events
        .iter()
        .map(String::as_str)
        .rposition(|recorded| recorded == "systemctl --user daemon-reload")
        .expect("rollback reload");
    assert!(disable < stop, "{events:?}");
    assert!(stop < removed, "{events:?}");
    assert!(removed < reload, "{events:?}");

    // The units the host had before are the only ones left.
    assert_eq!(runtime.file_text(TIMER_PATH), None);
    assert_eq!(
        runtime.file_text(SERVICE_PATH).as_deref(),
        Some(SERVICE_TEXT)
    );
}

#[test]
fn a_bus_that_refuses_the_connection_is_not_an_absent_manager() {
    // A bus that exists but denies or refuses the connection leaves the timer
    // live, so the probe must report a failure instead of "no systemd".
    for message in [
        "Failed to connect to bus: Permission denied\n",
        "Failed to connect to bus: Connection refused\n",
        "Failed to connect to bus: Operation not permitted\n",
    ] {
        let runtime = MockRuntime::linux();
        runtime.script(
            "systemctl",
            &["--user", "show-environment"],
            RunOutput {
                success: false,
                stderr: message.into(),
                ..Default::default()
            },
        );
        let error = systemd_probe(&runtime).unwrap_err();
        assert!(
            matches!(error, CoreError::CommandFailed(_)),
            "{message}: {error}"
        );
    }
}

#[test]
fn the_user_scope_bus_diagnostics_distinguish_absence_from_denial() {
    // systemd v256 names the user scope explicitly in the same diagnostics, so
    // both spellings have to be read the same way.
    for message in [
        "Failed to connect to user scope bus via local transport: No medium found\n",
        "Failed to connect to user scope bus via local transport: No such file or directory\n",
    ] {
        let runtime = MockRuntime::linux();
        runtime.script(
            "systemctl",
            &["--user", "show-environment"],
            RunOutput {
                success: false,
                stderr: message.into(),
                ..Default::default()
            },
        );
        assert!(!systemd_probe(&runtime).unwrap(), "{message}");
    }

    for message in [
        "Failed to connect to user scope bus via local transport: Permission denied\n",
        "Failed to connect to user scope bus via local transport: Connection refused\n",
    ] {
        let runtime = MockRuntime::linux();
        runtime.script(
            "systemctl",
            &["--user", "show-environment"],
            RunOutput {
                success: false,
                stderr: message.into(),
                ..Default::default()
            },
        );
        let error = systemd_probe(&runtime).unwrap_err();
        assert!(
            matches!(error, CoreError::CommandFailed(_)),
            "{message}: {error}"
        );
    }
}

#[test]
fn an_unset_bus_address_only_counts_on_the_error_line() {
    // A session without any bus address reports the variable as unset, and the
    // reason may be phrased as either `not set` or `not defined`.
    for message in [
        "Failed to connect to user scope bus via local transport: $DBUS_SESSION_BUS_ADDRESS and $XDG_RUNTIME_DIR not set\n",
        "Failed to connect to user scope bus via local transport: $DBUS_SESSION_BUS_ADDRESS and $XDG_RUNTIME_DIR not defined\n",
    ] {
        assert!(!probe_with_stderr(message).unwrap(), "{message}");
    }

    // A debug line that merely mentions the variable says nothing about the bus
    // that refused the connection on another line, so the failure is reported.
    for message in [
        "XDG_RUNTIME_DIR not set, skipping user units\nFailed to connect to bus: Connection refused\n",
        "XDG_RUNTIME_DIR not defined, skipping user units\nFailed to connect to user scope bus via local transport: Connection refused\n",
    ] {
        let error = probe_with_stderr(message).unwrap_err();
        assert!(
            matches!(error, CoreError::CommandFailed(_)),
            "{message}: {error}"
        );
    }
}

/// Run the systemd probe against a manager whose `show-environment` printed
/// `message` on stderr.
fn probe_with_stderr(message: &str) -> Result<bool, CoreError> {
    let runtime = MockRuntime::linux();
    runtime.script(
        "systemctl",
        &["--user", "show-environment"],
        RunOutput {
            success: false,
            stderr: message.into(),
            ..Default::default()
        },
    );
    systemd_probe(&runtime)
}

#[test]
fn systemd_remove_aborts_when_the_bus_denies_the_probe() {
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(TIMER_PATH, TIMER_TEXT);
    runtime.file(SERVICE_PATH, SERVICE_TEXT);
    // A denied connection is not an absent manager: the timer may still be
    // live, so nothing may be disabled or deleted.
    runtime.script(
        "systemctl",
        &["--user", "show-environment"],
        RunOutput {
            success: false,
            stderr: "Failed to connect to bus: Permission denied\n".into(),
            ..Default::default()
        },
    );

    let error = systemd_remove(&runtime).unwrap_err();
    assert!(
        error.to_string().contains("systemd user manager"),
        "{error}"
    );
    assert_eq!(runtime.file_text(TIMER_PATH).as_deref(), Some(TIMER_TEXT));
    assert_eq!(
        runtime.file_text(SERVICE_PATH).as_deref(),
        Some(SERVICE_TEXT)
    );
    assert!(runtime
        .calls("systemctl")
        .iter()
        .all(|call| call.args != args(&["--user", "disable", "--now", SYSTEMD_TIMER])));
}

#[test]
fn a_denied_manager_probe_rolls_back_the_new_crontab() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(TIMER_PATH, TIMER_TEXT);
    runtime.file(SERVICE_PATH, SERVICE_TEXT);
    // The probe that chooses the backend answers; the cleanup probe is denied
    // by the bus instead of finding no manager.
    runtime.script_sequence(
        "systemctl",
        &["--user", "show-environment"],
        vec![
            RunOutput {
                success: true,
                ..Default::default()
            },
            RunOutput {
                success: false,
                stderr: "Failed to connect to bus: Permission denied\n".into(),
                ..Default::default()
            },
        ],
    );
    runtime.script_success("crontab", &["-l"], "MAILTO=a\n");
    runtime.script_success("crontab", &["-"], "");

    // A day-of-month cron is installed through crontab, so the leftover systemd
    // timer is removed afterwards; that removal cannot be confirmed.
    let request = WarmupScheduleRequest {
        cron: Some("0 9 1 * *".into()),
        all: true,
        ..Default::default()
    };
    let error = warmup_enable_with(&paths, request, &runtime).unwrap_err();
    assert!(
        error.to_string().contains("systemd user manager"),
        "{error}"
    );

    // The unit files survive, and the fresh crontab block is rolled back.
    assert_eq!(runtime.file_text(TIMER_PATH).as_deref(), Some(TIMER_TEXT));
    assert_eq!(
        runtime.file_text(SERVICE_PATH).as_deref(),
        Some(SERVICE_TEXT)
    );
    let writes: Vec<RunCall> = runtime
        .calls("crontab")
        .into_iter()
        .filter(|call| call.args == ["-"])
        .collect();
    assert_eq!(writes.len(), 2, "{writes:?}");
    assert_eq!(writes[1].stdin.as_deref(), Some("MAILTO=a\n"));
}

#[test]
fn systemd_remove_aborts_when_the_manager_cannot_be_reached() {
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(TIMER_PATH, TIMER_TEXT);
    runtime.file(SERVICE_PATH, SERVICE_TEXT);
    // The probe times out, so the timer may still be live and must be kept.
    runtime.fail(
        "systemctl",
        &["--user", "show-environment"],
        "systemctl timed out",
    );

    let error = systemd_remove(&runtime).unwrap_err();
    assert!(error.to_string().contains("timed out"), "{error}");

    // Nothing is deleted or disabled behind the manager's back.
    assert_eq!(runtime.file_text(TIMER_PATH).as_deref(), Some(TIMER_TEXT));
    assert_eq!(
        runtime.file_text(SERVICE_PATH).as_deref(),
        Some(SERVICE_TEXT)
    );
    assert!(runtime
        .calls("systemctl")
        .iter()
        .all(|call| call.args != args(&["--user", "disable", "--now", SYSTEMD_TIMER])));
}

#[test]
fn a_failed_manager_probe_rolls_back_the_new_crontab() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(TIMER_PATH, TIMER_TEXT);
    runtime.file(SERVICE_PATH, SERVICE_TEXT);
    // The probe that chooses the backend answers; the cleanup probe does not.
    runtime.script_sequence(
        "systemctl",
        &["--user", "show-environment"],
        vec![
            RunOutput {
                success: true,
                ..Default::default()
            },
            RunOutput {
                success: false,
                stderr: "Failed to dump environment: Access denied\n".into(),
                ..Default::default()
            },
        ],
    );
    runtime.script_success("crontab", &["-l"], "MAILTO=a\n");
    runtime.script_success("crontab", &["-"], "");

    // A day-of-month cron is installed through crontab, so the leftover systemd
    // timer is removed afterwards; that removal cannot be confirmed.
    let request = WarmupScheduleRequest {
        cron: Some("0 9 1 * *".into()),
        all: true,
        ..Default::default()
    };
    let error = warmup_enable_with(&paths, request, &runtime).unwrap_err();
    assert!(
        error.to_string().contains("systemd user manager"),
        "{error}"
    );

    // The unit files survive, and the fresh crontab block is rolled back, so the
    // host never keeps two active schedules.
    assert_eq!(runtime.file_text(TIMER_PATH).as_deref(), Some(TIMER_TEXT));
    assert_eq!(
        runtime.file_text(SERVICE_PATH).as_deref(),
        Some(SERVICE_TEXT)
    );
    let writes: Vec<RunCall> = runtime
        .calls("crontab")
        .into_iter()
        .filter(|call| call.args == ["-"])
        .collect();
    assert_eq!(writes.len(), 2, "{writes:?}");
    assert_eq!(writes[1].stdin.as_deref(), Some("MAILTO=a\n"));
}

#[test]
fn systemd_remove_restores_the_units_when_the_reload_fails() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    runtime.file(TIMER_PATH, "[Timer]\nOnCalendar=*-*-* 09:30:00\n");
    runtime.file(SERVICE_PATH, "[Service]\nExecStart=/bin/acct\n");
    runtime.script(
        "systemctl",
        &["--user", "daemon-reload"],
        RunOutput {
            success: false,
            stderr: "Failed to reload daemon: Access denied\n".into(),
            ..Default::default()
        },
    );
    no_crontab(&runtime);

    let error = warmup_disable_with(&paths, &runtime).unwrap_err();
    let message = error.to_string();
    assert!(
        message.contains("Could not reload systemd user units"),
        "{message}"
    );
    // The reload failed, so the retried rollback reload fails too; the unit
    // files themselves are still restored.
    assert!(message.contains("rollback failed"), "{message}");
    assert_eq!(
        runtime.file_text(TIMER_PATH).as_deref(),
        Some("[Timer]\nOnCalendar=*-*-* 09:30:00\n")
    );
    assert_eq!(
        runtime.file_text(SERVICE_PATH).as_deref(),
        Some("[Service]\nExecStart=/bin/acct\n")
    );
}

#[test]
fn real_unit_files_replace_atomically_without_changing_the_parent_or_following_links() {
    let dir = tempdir();
    let path = dir.path().join("units").join(SYSTEMD_TIMER);
    assert_eq!(RealRuntime.read_file(&path).unwrap(), None);
    RealRuntime.write_file(&path, "first").unwrap();
    let parent = path.parent().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let before = fs::metadata(parent).unwrap().permissions();
    RealRuntime.write_file(&path, "second").unwrap();
    assert_eq!(before, fs::metadata(parent).unwrap().permissions());
    assert_eq!(RealRuntime.read_file(&path).unwrap().unwrap(), "second");
    assert_eq!(fs::read_dir(parent).unwrap().count(), 1);
    let link = parent.join(SYSTEMD_SERVICE);
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&path, &link);
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_file(&path, &link);
    if linked.is_ok() {
        assert!(RealRuntime.read_file(&link).is_err());
        assert!(RealRuntime.write_file(&link, "changed").is_err());
        assert!(RealRuntime.remove_file(&link).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "second");
    }
    fs::write(&path, [0xff]).unwrap();
    assert!(matches!(
        RealRuntime.read_file(&path),
        Err(CoreError::InvalidConfig(_))
    ));
    RealRuntime.remove_file(&path).unwrap();
    RealRuntime.remove_file(&path).unwrap();
}

#[test]
fn random_delay_survives_each_scheduler_command_and_invalid_bounds_fail() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let request = |mins| WarmupScheduleRequest {
        all: true,
        interval_mins: Some(90),
        jitter_mins: mins,
        ..Default::default()
    };
    for mins in [90, 91, 1441] {
        assert!(Plan::new(&paths, request(mins)).is_err());
    }
    let plan = Plan::new(&paths, request(20)).unwrap();
    let command =
        scheduled_command(Path::new("/bin/acct"), Path::new("/tmp/test home"), &plan).unwrap();
    for tokens in [
        split_windows_command(&windows_command_line(&command)),
        split_systemd_command(&systemd_exec_start(&command)),
        split_command(&single_quoted_command(&command)),
    ] {
        let parsed = parse_scheduled_targets(&tokens);
        assert!(parsed.all);
        assert!(parsed.accounts.is_empty());
        assert_eq!(parsed.jitter_mins, 20);
    }
}

#[test]
fn after_reset_schedule_is_explicit_five_minute_check_and_round_trips_flags() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    for request in [
        WarmupScheduleRequest {
            after_reset: true,
            ..Default::default()
        },
        WarmupScheduleRequest {
            after_reset: true,
            all: true,
            interval_mins: Some(5),
            ..Default::default()
        },
        WarmupScheduleRequest {
            after_reset: true,
            all: true,
            cron: Some("*/5 * * * *".into()),
            ..Default::default()
        },
        WarmupScheduleRequest {
            after_reset: true,
            all: true,
            jitter_mins: 301,
            ..Default::default()
        },
    ] {
        assert!(Plan::new(&paths, request).is_err());
    }
    let plan = Plan::new(
        &paths,
        WarmupScheduleRequest {
            after_reset: true,
            all: true,
            jitter_mins: 300,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(plan.after_reset);
    assert_eq!(plan.schedule.interval_mins(), Some(5));
    let command = scheduled_command(Path::new("/bin/acct"), &paths.data_dir, &plan).unwrap();
    for tokens in [
        split_windows_command(&windows_command_line(&command)),
        split_systemd_command(&systemd_exec_start(&command)),
        split_command(&single_quoted_command(&command)),
    ] {
        let parsed = parse_scheduled_targets(&tokens);
        assert!(parsed.after_reset && parsed.all);
        assert_eq!(parsed.jitter_mins, 300);
        assert!(parsed.accounts.is_empty());
        validate_windows_scheduled_args(&tokens[1..]).unwrap();
    }
    // This uses a recording mock, not the machine scheduler; only temp data ledger is written.
    let runtime = MockRuntime::windows();
    runtime.allow("schtasks.exe");
    let result = warmup_enable_with(
        &paths,
        WarmupScheduleRequest {
            after_reset: true,
            all: true,
            jitter_mins: 10,
            ..Default::default()
        },
        &runtime,
    )
    .unwrap();
    assert!(result.enabled && result.after_reset);
    assert_eq!(result.interval_mins, Some(5));
    assert!(result.command.as_deref().unwrap().contains("--after-reset"));
}

#[test]
fn corrupt_reset_ledger_blocks_native_enable_and_disable_before_any_scheduler_call() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    fs::create_dir_all(&paths.data_dir).unwrap();
    fs::write(
        paths.data_dir.join("codex-reset-warmup-v1.json"),
        b"{bad fixture",
    )
    .unwrap();
    let runtime = MockRuntime::windows();
    runtime.allow("schtasks.exe");
    let enable = warmup_enable_with(
        &paths,
        WarmupScheduleRequest {
            after_reset: true,
            all: true,
            ..Default::default()
        },
        &runtime,
    );
    assert!(enable.is_err());
    assert!(warmup_disable_with(&paths, &runtime).is_err());
    assert!(runtime.calls("schtasks.exe").is_empty());
}

#[test]
fn failed_native_replacement_restores_only_an_exact_verified_previous_reset_task() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let mut original = MockRuntime::windows();
    // The mock Windows task runs on both hosts. Use a native-compatible
    // synthetic absolute path so file_name() really observes acct.exe on Unix.
    original.exe = tmp.path().join("acct.exe");
    original.allow("schtasks.exe");
    let installed = warmup_enable_with(
        &paths,
        WarmupScheduleRequest {
            after_reset: true,
            all: true,
            jitter_mins: 30,
            ..Default::default()
        },
        &original,
    )
    .unwrap();
    let command = split_windows_command(installed.command.as_deref().unwrap());
    let xml = format!("<Task><Triggers><Repetition><Interval>PT5M</Interval></Repetition></Triggers><Actions><Exec><Command>{}</Command><Arguments>{}</Arguments></Exec></Actions></Task>",
        command[0],windows_command_line(&command[1..]));
    let mut failing = MockRuntime::windows();
    failing.lock_dir = original.lock_dir.clone();
    failing.exe = original.exe.clone();
    failing.script_success("schtasks.exe", &["/Query", "/TN", TASK_NAME, "/XML"], &xml);
    let failure = warmup_enable_with(
        &paths,
        WarmupScheduleRequest {
            interval_mins: Some(60),
            all: true,
            ..Default::default()
        },
        &failing,
    )
    .unwrap_err();
    failing.script_success("schtasks.exe", &["/Query", "/TN", TASK_NAME, "/XML"], &xml);
    let status = warmup_status_with(&paths, &failing).unwrap();
    assert!(
        !failure
            .to_string()
            .contains("previous reset schedule was not safely restored"),
        "original reset ledger must be restored: {failure}"
    );
    assert!(
        !status
            .warning
            .as_deref()
            .is_some_and(|w| w.contains("ledger is not confirmed active")),
        "original reset ledger must be restored: {status:?}"
    );
    assert!(status.enabled && status.warning.as_deref().is_some_and(|w| w.contains("dispatch is blocked")), "prior native task may be restored but its generation stays revoked: {failure}; status={status:?}");
    assert!(
        pending_state(&failing)
            .get("pending_native_transition")
            .is_none(),
        "exact old native XML permits closing the transition"
    );

    let mut uncertain = MockRuntime::windows();
    uncertain.lock_dir = original.lock_dir.clone();
    uncertain.exe = original.exe.clone();
    let foreign = xml.replace(WINDOWS_LAUNCHER, "other.exe");
    uncertain.script_success(
        "schtasks.exe",
        &["/Query", "/TN", TASK_NAME, "/XML"],
        &foreign,
    );
    let failed = warmup_enable_with(
        &paths,
        WarmupScheduleRequest {
            interval_mins: Some(60),
            all: true,
            ..Default::default()
        },
        &uncertain,
    )
    .unwrap_err();
    assert!(matches!(failed, CoreError::RecoveryRequired(_)), "{failed}");
    assert!(failed.to_string().contains("recovery-ack"), "{failed}");
    assert_eq!(
        pending_state(&uncertain)["pending_native_transition"]["kind"],
        "enable"
    );
    uncertain.script_success("schtasks.exe", &["/Query", "/TN", TASK_NAME, "/XML"], &xml);
    assert!(warmup_status_with(&paths, &uncertain)
        .unwrap()
        .warning
        .as_deref()
        .is_some_and(|s| s.contains("Unresolved native warmup transition")));
    let reset_ledger: serde_json::Value = serde_json::from_slice(
        &fs::read(paths.data_dir.join("codex-reset-warmup-v1.json")).unwrap(),
    )
    .unwrap();
    assert!(reset_ledger
        .get("mode")
        .is_none_or(serde_json::Value::is_null));
    assert!(matches!(
        warmup_enable_with(&paths, WarmupScheduleRequest::default(), &uncertain),
        Err(CoreError::RecoveryRequired(_))
    ));
}

mod fleet_coordination {
    use super::*;
    use chrono::{Local, TimeZone};
    use std::process::{Child, Command};

    fn node(root: &Path) -> (Paths, MockRuntime) {
        let paths = Paths::from_dirs(
            root.join("home"),
            root.join("slots-data"),
            Some(root.join("desktop")),
            None,
        );
        let mut rt = MockRuntime::linux();
        rt.lock_dir = root.join("scheduler-local");
        rt.mark_unavailable("systemctl");
        no_crontab(&rt);
        rt.allow("crontab");
        (paths, rt)
    }
    fn install(
        paths: &Paths,
        rt: &MockRuntime,
        request: WarmupScheduleRequest,
    ) -> (String, String) {
        let result = warmup_enable_with(paths, request, rt).unwrap();
        let command = result.command.unwrap();
        let tokens = split_command(&command);
        let n = tokens.iter().position(|s| s == "--fleet-tick").unwrap();
        (tokens[n + 1].clone(), command)
    }
    fn fake_installed(rt: &MockRuntime, command: &str, expression: &str) {
        rt.script_success(
            "crontab",
            &["-l"],
            &format!("{CRON_BEGIN}\n{expression} {command} >/dev/null 2>&1\n{CRON_END}\n"),
        );
    }
    #[test]
    fn enrolled_nodes_have_one_explicit_authority_for_all_three_cadences() {
        let tmp = tempdir();
        let (a, ra) = node(&tmp.path().join("A"));
        let (b, rb) = node(&tmp.path().join("B"));
        let leader = fleet::configure(&a, "primary", &ra).unwrap().fleet.unwrap();
        let peer = fleet::configure(&b, &leader.instance, &rb)
            .unwrap()
            .fleet
            .unwrap();
        assert_ne!(peer.instance, leader.instance);
        assert_eq!(warmup_status_with(&b, &rb).unwrap().fleet, Some(peer));
        assert!(fleet::configure(&b, "primary", &rb).is_err()); // no implicit self-election
        for request in [
            WarmupScheduleRequest {
                interval_mins: Some(15),
                all: true,
                ..Default::default()
            },
            WarmupScheduleRequest {
                cron: Some("*/5 * * * *".into()),
                all: true,
                ..Default::default()
            },
            WarmupScheduleRequest {
                after_reset: true,
                all: true,
                ..Default::default()
            },
        ] {
            assert!(warmup_enable_with(&b, request.clone(), &rb).is_err());
            let (ticket, cmd) = install(&a, &ra, request);
            assert!(fleet::gate(&a, &ra, Some(&ticket)).is_ok());
            assert!(fleet::gate(&b, &rb, Some(&ticket)).is_err());
            assert!(fleet::gate(&b, &rb, None).is_err()); // unmarked timer including zero jitter
            assert!(fleet::gate(&a, &ra, None).is_err());
            let altered = Paths::from_dirs(
                tmp.path().join("other-home"),
                tmp.path().join("other-data"),
                None,
                None,
            );
            assert!(fleet::gate(&altered, &ra, Some(&ticket)).is_err());
            fake_installed(&ra, &cmd, "*/5 * * * *");
            assert!(fleet::configure(&a, "leave", &ra).is_err()); // remove existing schedule first
            no_crontab(&ra);
            warmup_disable_with(&a, &ra).unwrap();
            assert!(fleet::gate(&a, &ra, Some(&ticket)).is_err());
        }
        assert!(fleet::configure(&a, "leave", &ra).unwrap().fleet.is_none());
        assert!(fleet::gate(&b, &rb, None).is_err()); // primary leaving never promotes a peer
    }
    #[test]
    fn deployed_record_cannot_be_cloned_as_a_second_primary() {
        let tmp = tempdir();
        let (a, ra) = node(&tmp.path().join("A"));
        let (b, rb) = node(&tmp.path().join("B"));
        fleet::configure(&a, "primary", &ra).unwrap();
        fs::create_dir_all(rb.lock_dir().unwrap()).unwrap();
        let f = "warmup-fleet-v1.json";
        fs::copy(
            ra.lock_dir().unwrap().join(f),
            rb.lock_dir().unwrap().join(f),
        )
        .unwrap();
        assert!(warmup_status_with(&b, &rb).is_err());
        assert!(fleet::gate(&b, &rb, None).is_err());
    }

    // Child processes have no access to real schedulers, credentials or providers.
    // They load two separately enrolled temporary host profiles and the same
    // frozen native cron fixture. Only a successful durable claim writes a receipt.
    #[test]
    fn process_child() {
        let Some(root) = std::env::var_os("ACCT_TEST_FLEET_FIXTURE") else {
            return;
        };
        let root = PathBuf::from(root);
        let (p, r) = node(&root.join(std::env::var("ACCT_TEST_FLEET_NODE").unwrap()));
        let id = std::env::var("ACCT_TEST_FLEET_WORKER").unwrap();
        let ticket = fs::read_to_string(root.join("ticket")).unwrap();
        let cmd = fs::read_to_string(root.join("command")).unwrap();
        let expr = std::env::var("ACCT_TEST_FLEET_CRON").unwrap();
        fake_installed(&r, &cmd, &expr);
        fs::write(root.join(format!("ready-{id}")), b"ready").unwrap();
        let until = Instant::now() + Duration::from_secs(15);
        while !root.join("go").is_file() {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(5));
        }
        let at = std::env::var("ACCT_TEST_FLEET_AT")
            .unwrap()
            .parse()
            .unwrap();
        if let Ok(Some(_)) = fleet::reserve_periodic(
            &p,
            &r,
            &[],
            true,
            0,
            &ticket,
            Local.timestamp_opt(at, 0).unwrap(),
        ) {
            fs::write(
                root.join(format!("claim-{id}")),
                b"claimed before synthetic provider failure",
            )
            .unwrap();
        }
    }
    fn fork_child(root: &Path, id: &str, node: &str, expr: &str, at: i64) -> Child {
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "schedule::tests::fleet_coordination::process_child",
                "--nocapture",
            ])
            .env("ACCT_TEST_FLEET_FIXTURE", root)
            .env("ACCT_TEST_FLEET_NODE", node)
            .env("ACCT_TEST_FLEET_WORKER", id)
            .env("ACCT_TEST_FLEET_CRON", expr)
            .env("ACCT_TEST_FLEET_AT", at.to_string())
            .spawn()
            .unwrap()
    }
    #[test]
    fn two_processes_race_then_restart_no_replay_for_interval_and_cron() {
        for (request, expr) in [
            (
                WarmupScheduleRequest {
                    interval_mins: Some(15),
                    all: true,
                    ..Default::default()
                },
                "*/15 * * * *",
            ),
            (
                WarmupScheduleRequest {
                    cron: Some("* * * * *".into()),
                    all: true,
                    ..Default::default()
                },
                "* * * * *",
            ),
        ] {
            let tmp = tempdir();
            let root = tmp.path();
            let (a, ra) = node(&root.join("A"));
            let (b, rb) = node(&root.join("B"));
            let leader = fleet::configure(&a, "primary", &ra).unwrap().fleet.unwrap();
            fleet::configure(&b, &leader.instance, &rb).unwrap();
            let (ticket, cmd) = install(&a, &ra, request);
            fs::write(root.join("command"), cmd).unwrap();
            fs::write(root.join("ticket"), ticket).unwrap();
            let at = 1_800_000_000;
            let mut children = vec![
                fork_child(root, "one", "A", expr, at),
                fork_child(root, "two", "A", expr, at),
                fork_child(root, "peer", "B", expr, at + 86400),
            ];
            let until = Instant::now() + Duration::from_secs(15);
            while ["one", "two", "peer"]
                .iter()
                .any(|id| !root.join(format!("ready-{id}")).is_file())
            {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(5));
            }
            fs::write(root.join("go"), b"go").unwrap();
            for child in &mut children {
                assert!(child.wait().unwrap().success());
            }
            assert_ne!(
                root.join("claim-one").is_file(),
                root.join("claim-two").is_file()
            );
            assert!(!root.join("claim-peer").exists());
            assert!(fork_child(root, "restart", "A", expr, at + 1)
                .wait()
                .unwrap()
                .success());
            assert!(!root.join("claim-restart").exists());
            assert!(fork_child(root, "backwards", "A", expr, at - 120)
                .wait()
                .unwrap()
                .success());
            assert!(!root.join("claim-backwards").exists());
            assert!(fork_child(root, "next", "A", expr, at + 900)
                .wait()
                .unwrap()
                .success());
            assert!(root.join("claim-next").is_file());
        }
    }
    #[test]
    fn owners_not_aliases_control_dispatch_including_uncertain_errors() {
        use crate::codex::tests::auth;
        use acct_protocol::{AccountScope, CodexQuotaEntry, CodexQuotaSource, ExitCode};
        let tmp = tempdir();
        let (p, _) = node(tmp.path());
        let h = Headless::from_paths(&p).unwrap();
        for (alias, owner, g) in [
            ("alpha", "same", 1),
            ("beta", "same", 2),
            ("gamma", "other", 1),
        ] {
            let home = h.init_headless_dir(alias).unwrap();
            fs::write(home.join("auth.json"), auth(owner, g)).unwrap();
        }
        // Capture while all three authorized accounts exist.  The missing
        // fourth slot simulates one originally authorized then removed.
        let home = h.init_headless_dir("absent").unwrap();
        fs::write(home.join("auth.json"), auth("removed", 1)).unwrap();
        let plan = Plan::new(
            &p,
            WarmupScheduleRequest {
                accounts: args(&["alpha", "beta", "gamma", "absent"]),
                ..Default::default()
            },
        )
        .unwrap();
        fs::remove_file(home.join("auth.json")).unwrap();
        let mut calls = vec![];
        let (result, code, warnings, _) =
            fleet::dispatch_batch(plan.confirmed_bindings().unwrap(), |alias, admit| {
                h.warmup_reset_with(
                    alias,
                    |owner, home, _slot| admit(owner, home),
                    |_| {
                        calls.push(alias.to_owned());
                        if alias == "alpha" {
                            Err(CoreError::CommandFailed(
                                "synthetic uncertain outcome".into(),
                            ))
                        } else {
                            Ok(())
                        }
                    },
                    |name, home| {
                        Some(CodexQuotaEntry {
                            alias: name.into(),
                            quota_identity: None,
                            scope: AccountScope::Headless,
                            codex_home: home.display().to_string(),
                            email: None,
                            plan: None,
                            source: CodexQuotaSource::LiveRpc,
                            snapshot_at: None,
                            ordinary_usage_allowed: None,
                            rate_limit_reset_credits: None,
                            windows: Default::default(),
                            fallback_reason: None,
                            error: None,
                        })
                    },
                )
            });
        assert_eq!(calls, ["alpha", "gamma"]);
        assert_eq!(code, ExitCode::PartialFailure);
        assert_eq!(result.results.len(), 3);
        assert_eq!(warnings.len(), 1);
    }
}

#[test]
fn reviewed_warmup_enable_refuses_reused_missing_unknown_and_new_targets_before_scheduler_writes() {
    use crate::codex::tests::auth;
    let tmp = tempdir();
    let paths = paths(&tmp);
    let headless = Headless::from_paths(&paths).unwrap();
    let old_raw = auth("old-user", 1);
    let home = headless.init_headless_dir("work").unwrap();
    let auth_file = home.join("auth.json");
    fs::write(&auth_file, &old_raw).unwrap();
    let expected = WarmupTargetExpectation {
        alias: "work".into(),
        owner: parse_auth(&old_raw).unwrap().owner(),
        home_sha256: digest(&crate::journal::home_string(&home)),
    };
    let rt = MockRuntime::windows();
    rt.allow("schtasks.exe");
    let request =
        |all: bool, expected_targets: Vec<WarmupTargetExpectation>| WarmupScheduleRequest {
            accounts: if all { vec![] } else { vec!["work".into()] },
            all,
            expected_targets: Some(expected_targets),
            ..Default::default()
        };
    let blocked = |request| {
        assert!(warmup_enable_with(&paths, request, &rt).is_err());
        // Slot coordination files may already exist, but the scheduler itself,
        // fleet generation and reset ledger must not be changed.
        assert!(rt.runs.borrow().is_empty());
        assert!(rt.files.borrow().is_empty());
        assert!(!rt.lock_dir().unwrap().join("warmup-fleet-v1.json").exists());
        assert!(!paths.data_dir.join("codex-reset-warmup-v1.json").exists());
    };
    fs::write(&auth_file, auth("replacement-user", 1)).unwrap();
    blocked(request(false, vec![expected.clone()]));
    fs::write(&auth_file, &old_raw).unwrap();
    blocked(request(
        false,
        vec![WarmupTargetExpectation {
            home_sha256: "b".repeat(64),
            ..expected.clone()
        }],
    ));
    blocked(request(false, vec![expected.clone(), expected.clone()]));
    fs::remove_file(&auth_file).unwrap();
    blocked(request(false, vec![expected.clone()]));
    fs::write(&auth_file, &old_raw).unwrap();

    // An all-accounts confirmation cannot include a config-only or newly
    // added registered slot that was not in the reviewed roster.
    let other_home = headless.init_headless_dir("new").unwrap();
    blocked(request(true, vec![expected.clone()]));
    let other_raw = auth("another-user", 1);
    fs::write(other_home.join("auth.json"), &other_raw).unwrap();
    blocked(request(true, vec![expected.clone()]));
    let other = WarmupTargetExpectation {
        alias: "new".into(),
        owner: parse_auth(&other_raw).unwrap().owner(),
        home_sha256: digest(&crate::journal::home_string(&other_home)),
    };
    let installed = warmup_enable_with(
        &paths,
        request(true, vec![expected.clone(), other.clone()]),
        &rt,
    )
    .unwrap();
    assert!(installed.enabled);
    let command = installed.command.unwrap();
    assert!(!command.contains("--expect-targets-json"));
    for digest in [
        &expected.owner,
        &expected.home_sha256,
        &other.owner,
        &other.home_sha256,
    ] {
        assert!(!command.contains(digest.as_str()));
    }
    let ticket = split_windows_command(&command).last().unwrap().clone();
    let plan = fleet::bound_plan(&paths, &rt, Some(&ticket)).unwrap();
    assert_eq!(plan.confirmed_bindings().unwrap().len(), 2);
    assert!(plan
        .confirmed_bindings()
        .unwrap()
        .iter()
        .any(|b| b.alias == expected.alias
            && b.owner.as_deref() == Some(expected.owner.as_str())
            && b.home == expected.home_sha256));
}

#[test]
fn standalone_plan_freezes_all_slots_and_never_dispatches_reused_renamed_or_unknown_aliases() {
    use crate::codex::tests::auth;
    use acct_protocol::ExitCode;
    let tmp = tempdir();
    let paths = paths(&tmp);
    let h = Headless::from_paths(&paths).unwrap();
    for (alias, owner, generation) in [
        ("reuse", "original", 1),
        ("rename", "rename-owner", 1),
        ("safe", "safe-owner", 1),
        ("safe-copy", "safe-owner", 2),
    ] {
        let home = h.init_headless_dir(alias).unwrap();
        fs::write(home.join("auth.json"), auth(owner, generation)).unwrap();
    }
    // A registered but unauthenticated slot is not implicitly authorized by
    // today's plan merely because someone signs into it later.
    h.init_headless_dir("unsigned").unwrap();
    let rt = MockRuntime::windows();
    rt.allow("schtasks.exe");
    let installed = warmup_enable_with(
        &paths,
        WarmupScheduleRequest {
            all: true,
            ..Default::default()
        },
        &rt,
    )
    .unwrap();
    assert!(installed.enabled && installed.fleet.is_none());
    assert!(installed
        .warning
        .as_deref()
        .unwrap()
        .contains("fixed snapshot of 5"));
    assert!(installed
        .warning
        .as_deref()
        .unwrap()
        .contains("no confirmed login"));
    let cmd = split_windows_command(installed.command.as_deref().unwrap());
    let ticket = cmd.last().unwrap();
    assert!(fleet::valid_id(ticket));
    assert!(fleet::gate(&paths, &rt, Some(ticket)).is_ok());
    let plan = fleet::bound_plan(&paths, &rt, Some(ticket)).unwrap();
    assert_eq!(plan.confirmed_bindings().unwrap().len(), 5);
    assert_eq!(
        plan.confirmed_bindings()
            .unwrap()
            .iter()
            .filter(|b| b.owner.is_none())
            .count(),
        1
    );

    // Real managed rename/remove/login semantics for synthetic slots only.
    h.remove("reuse").unwrap();
    let reuse = h.init_headless_dir("reuse").unwrap();
    fs::write(reuse.join("auth.json"), auth("replacement", 1)).unwrap();
    h.rename("rename", "moved").unwrap();
    fs::write(
        h.home("unsigned").unwrap().join("auth.json"),
        auth("new-login", 1),
    )
    .unwrap();
    fs::write(
        h.init_headless_dir("later").unwrap().join("auth.json"),
        auth("later-owner", 1),
    )
    .unwrap();

    let mut dispatched = vec![];
    let (data, code, warnings, _) =
        fleet::dispatch_batch(plan.confirmed_bindings().unwrap(), |alias, admit| {
            h.warmup_reset_with(
                alias,
                |owner, home, _slot| admit(owner, home),
                |_| {
                    dispatched.push(alias.to_owned());
                    Err(CoreError::CommandFailed(
                        "synthetic uncertain outcome".into(),
                    ))
                },
                |_, _| None,
            )
        });
    // Only one originally bound account is called, even after uncertainty,
    // despite a second independent grant in another originally bound slot.
    assert_eq!(dispatched, ["safe"]);
    assert_eq!(code, ExitCode::GeneralError);
    assert_eq!(data.results.len(), 4);
    assert!(data.results.iter().all(|r| r.error.is_some()));
    assert_eq!(warnings.len(), 1);
    assert!(data.results.iter().any(|r| r.alias == "reuse"
        && r.error
            .as_ref()
            .unwrap()
            .message
            .contains("identity or home changed")));
    assert!(data.results.iter().any(|r| r.alias == "unsigned"
        && r.error
            .as_ref()
            .unwrap()
            .message
            .contains("no confirmed login")));
    assert!(!data
        .results
        .iter()
        .any(|r| r.alias == "later" || r.alias == "moved"));

    // Reconstruct an older on-disk plan, with matching ticket/native command
    // but no identity evidence. It must remain readable and not dispatch.
    let state_path = rt.lock_dir().unwrap().join("warmup-fleet-v1.json");
    let mut legacy: serde_json::Value =
        serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    legacy["active"].as_object_mut().unwrap().remove("bindings");
    crate::vault::atomic_write(&state_path, &serde_json::to_vec(&legacy).unwrap()).unwrap();
    assert!(fleet::gate(&paths, &rt, Some(ticket)).is_err());
    assert!(fleet::gate(&paths, &rt, None).is_err());
    let xml = format!("<Task><Triggers><Repetition><Interval>PT240M</Interval></Repetition></Triggers><Actions><Exec><Command>{}</Command><Arguments>{}</Arguments></Exec></Actions></Task>", cmd[0], windows_command_line(&cmd[1..]));
    rt.script_success("schtasks.exe", &["/Query", "/TN", TASK_NAME, "/XML"], &xml);
    let status = warmup_status_with(&paths, &rt).unwrap();
    assert!(status.enabled && status.warning.as_deref().unwrap().contains("re-enable"));
    // The legacy non-manual CLI branch refuses before touching RealRuntime.
    let err = run_warmup(
        &paths,
        WarmupInvocation {
            aliases: &[],
            all: true,
            jitter: 0,
            timeout: 1,
            after_reset: false,
            ticket: None,
            manual: false,
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("--manual"));
}

#[test]
fn fleet_cas_rejects_wrong_device_and_stale_role_before_native_commands() {
    let tmp = tempdir();
    let mut rt = MockRuntime::linux();
    rt.lock_dir = tmp.path().join("local");
    no_crontab(&rt);
    let p = paths(&tmp);
    let id = warmup_status_with(&p, &rt).unwrap().scheduler_id.unwrap();
    let old = rt.runs.borrow().len();
    assert!(fleet::configure_checked(&p, "primary", &"f".repeat(32), None, &rt).is_err());
    assert_eq!(rt.runs.borrow().len(), old);
    fleet::configure_checked(&p, "primary", &id, None, &rt).unwrap();
    let old = rt.runs.borrow().len();
    assert!(fleet::configure_checked(&p, "leave", &id, None, &rt).is_err());
    assert_eq!(rt.runs.borrow().len(), old);
    assert_eq!(fleet::status(&rt).unwrap().unwrap().authority, id);
}

#[test]
fn fleet_checks_installed_cadence_revoked_generation_and_real_timer_variance() {
    use chrono::{Local, TimeZone};
    let tmp = tempdir();
    let mut rt = MockRuntime::linux();
    rt.lock_dir = tmp.path().join("instance");
    no_crontab(&rt);
    rt.mark_unavailable("systemctl");
    rt.allow("crontab");
    let p = paths(&tmp);
    fleet::configure(&p, "primary", &rt).unwrap();
    let req = WarmupScheduleRequest {
        interval_mins: Some(15),
        all: true,
        ..Default::default()
    };
    let installed = warmup_enable_with(&p, req.clone(), &rt).unwrap();
    let command = installed.command.unwrap();
    let ticket = split_command(&command).last().unwrap().clone();
    let fake = |cron: &str| {
        rt.script_success(
            "crontab",
            &["-l"],
            &format!("{CRON_BEGIN}\n{cron} {command} >/dev/null 2>&1\n{CRON_END}\n"),
        )
    };
    let claim = |n: i64| {
        fleet::reserve_periodic(
            &p,
            &rt,
            &[],
            true,
            0,
            &ticket,
            Local.timestamp_opt(1_800_000_000 + n, 0).unwrap(),
        )
    };
    fake("0 1 * * *");
    assert!(claim(0).is_err());
    assert!(warmup_status_with(&p, &rt)
        .unwrap()
        .warning
        .unwrap()
        .contains("dispatch is blocked"));
    fake("*/15 * * * *");
    assert!(claim(0).unwrap().is_some());
    assert!(claim(1).unwrap().is_none());
    assert!(claim(898).unwrap().is_some());
    assert!(claim(903).unwrap().is_none());
    assert!(claim(1750).unwrap().is_none());
    assert!(claim(1800).unwrap().is_some());
    rt.fail("crontab", &["-"], "Synthetic update failure");
    assert!(warmup_enable_with(&p, req, &rt).is_err());
    let stale = warmup_status_with(&p, &rt).unwrap();
    assert!(stale.enabled && stale.warning.unwrap().contains("dispatch is blocked"));
    assert!(claim(2700).is_err());
    assert!(pending_state(&rt).get("pending_native_transition").is_none(),
        "unchanged absent systemd backend and exact previous crontab permit closing the known failed transition");
}

// These fixtures start with no registered fleet plan. Even if individual
// native rollback calls complete or the old unit files are restored, their
// full native absence cannot be established. Preserve the fence and report
// the original native error rather than claiming a confirmed rollback.
fn assert_native_recovery_pending(
    runtime: &dyn ScheduleRuntime,
    error: CoreError,
    kind: &str,
    original_error: &str,
) {
    assert!(matches!(error, CoreError::RecoveryRequired(_)), "{error}");
    let message = error.to_string();
    assert!(message.contains(original_error), "{message}");
    let state = pending_state(runtime);
    let marker = &state["pending_native_transition"];
    assert_eq!(marker["kind"], kind);
    let id = marker["id"].as_str().unwrap();
    assert!(fleet::valid_id(id));
    assert!(state["active"].is_null());
    assert!(
        message.contains(id) && message.contains("recovery-ack"),
        "{message}"
    );
}

fn pending_state(runtime: &dyn ScheduleRuntime) -> serde_json::Value {
    serde_json::from_slice(&fs::read(runtime.lock_dir().unwrap().join(fleet::STATE)).unwrap())
        .unwrap()
}

#[test]
fn scheduler_pending_transition_survives_crash_and_rejects_legacy_reader_and_replay() {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PreviousState {
        instance: String,
        authority: Option<String>,
        active_dir: Option<PathBuf>,
        active: Option<Plan>,
        last_periodic: i64,
        last_interval_due: i64,
        last_calendar: i64,
    }
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::windows();
    runtime.allow("schtasks.exe");
    let old = warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime).unwrap();
    let ticket = split_windows_command(old.command.as_deref().unwrap())
        .last()
        .unwrap()
        .clone();
    let raw = fs::read(runtime.lock_dir.join(fleet::STATE)).unwrap();
    let prior: PreviousState = serde_json::from_slice(&raw).unwrap();
    assert!(
        fleet::valid_id(&prior.instance) && prior.active.is_some() && prior.active_dir.is_some()
    );
    assert!(prior.authority.is_none());
    assert_eq!(
        (
            prior.last_periodic,
            prior.last_interval_due,
            prior.last_calendar
        ),
        (0, 0, 0)
    );

    // Durable publication, then simulated crash before the first native write.
    {
        let _lock = schedule_lock(&runtime).unwrap();
        let mut plan = Plan::new(&paths, WarmupScheduleRequest::default()).unwrap();
        let _stage = fleet::stage_plan(&paths, &runtime, &mut plan).unwrap();
    }
    let state = pending_state(&runtime);
    let id = state["pending_native_transition"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let instance = state["instance"].as_str().unwrap().to_owned();
    assert_eq!(state["pending_native_transition"]["kind"], "enable");
    assert!(state["active"].is_null());
    assert!(serde_json::from_slice::<PreviousState>(
        &fs::read(runtime.lock_dir.join(fleet::STATE)).unwrap()
    )
    .is_err());
    let before_raw = fs::read(runtime.lock_dir.join(fleet::STATE)).unwrap();
    let calls = runtime.calls("schtasks.exe").len();
    assert!(matches!(
        warmup_enable_with(&paths, WarmupScheduleRequest::default(), &runtime),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert!(matches!(
        warmup_disable_with(&paths, &runtime),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert!(matches!(
        fleet::configure_checked(&paths, "primary", &instance, None, &runtime),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert!(fleet::gate(&paths, &runtime, Some(&ticket)).is_err());
    assert_eq!(runtime.calls("schtasks.exe").len(), calls);
    let status = warmup_status_with(&paths, &runtime).unwrap_err();
    assert!(
        status.to_string().contains(&id)
            && status.to_string().contains(&instance)
            && status.to_string().contains("recovery-ack")
    );
    assert!(matches!(
        warmup_recovery_ack_with(&paths, &instance, &id, &runtime),
        Err(CoreError::RecoveryRequired(_))
    ));
    runtime.native_boot.set([2; 32]);
    assert!(matches!(
        warmup_recovery_ack_with(&paths, &"f".repeat(32), &id, &runtime),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert!(matches!(
        warmup_recovery_ack_with(&paths, &instance, &"f".repeat(32), &runtime),
        Err(CoreError::RecoveryRequired(_))
    ));
    let alternate = Paths::from_dirs(
        tmp.path().join("home"),
        tmp.path().join("other-data"),
        None,
        None,
    );
    assert!(matches!(
        warmup_recovery_ack_with(&alternate, &instance, &id, &runtime),
        Err(CoreError::RecoveryRequired(_))
    ));
    runtime.script_success(
        "schtasks.exe",
        &["/Query", "/FO", "CSV", "/NH"],
        &format!(r#""{TASK_NAME}","fixture""#),
    );
    assert!(matches!(
        warmup_recovery_ack_with(&paths, &instance, &id, &runtime),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert_eq!(
        fs::read(runtime.lock_dir.join(fleet::STATE)).unwrap(),
        before_raw
    );
    runtime.script_success(
        "schtasks.exe",
        &["/Query", "/FO", "CSV", "/NH"],
        "malformed native task output",
    );
    assert!(warmup_recovery_ack_with(&paths, &instance, &id, &runtime).is_err());
    runtime.script_success("schtasks.exe", &["/Query", "/FO", "CSV", "/NH"], "");
    let result = warmup_recovery_ack_with(&paths, &instance, &id, &runtime).unwrap();
    assert!(
        !result.enabled
            && result
                .warning
                .unwrap()
                .contains("Dispatch remains disarmed")
    );
    assert!(fleet::gate(&paths, &runtime, Some(&ticket)).is_err());
    let raw = fs::read(runtime.lock_dir.join(fleet::STATE)).unwrap();
    let after: PreviousState = serde_json::from_slice(&raw).unwrap();
    assert!(after.active.is_none());
    assert!(pending_state(&runtime)
        .get("pending_native_transition")
        .is_none());
    assert!(!runtime.calls("schtasks.exe")[calls..]
        .iter()
        .any(|c| c.args[0] == "/Create" || c.args[0] == "/Delete"));
}

#[test]
fn scheduler_recovery_ack_requires_exact_new_boot_and_no_linux_native_task_or_job() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let runtime = MockRuntime::linux();
    runtime.allow("systemctl");
    no_crontab(&runtime);
    {
        let _lock = schedule_lock(&runtime).unwrap();
        fleet::stage_disable(&paths, &runtime).unwrap();
    }
    let state = pending_state(&runtime);
    let id = state["pending_native_transition"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let instance = state["instance"].as_str().unwrap().to_owned();
    assert_eq!(state["pending_native_transition"]["kind"], "disable");
    runtime.native_boot.set([2; 32]);
    for unit in [SYSTEMD_TIMER, SYSTEMD_SERVICE] {
        runtime.script_success(
            "systemctl",
            &[
                "--user",
                "show",
                "--all",
                "--property=LoadState",
                "--property=FragmentPath",
                "--property=DropInPaths",
                unit,
            ],
            "LoadState=not-found
FragmentPath=
DropInPaths=
",
        );
    }
    let job_args = [
        "--user",
        "list-jobs",
        "--no-pager",
        "--no-legend",
        "--plain",
    ];
    runtime.file(TIMER_PATH, TIMER_TEXT);
    assert!(warmup_recovery_ack_with(&paths, &instance, &id, &runtime).is_err());
    runtime.files.borrow_mut().remove(Path::new(TIMER_PATH));
    runtime.script_success(
        "systemctl",
        &job_args,
        &format!(
            "7 {SYSTEMD_TIMER} start waiting
"
        ),
    );
    assert!(warmup_recovery_ack_with(&paths, &instance, &id, &runtime).is_err());
    runtime.script_success("systemctl", &job_args, "unverified job output");
    assert!(warmup_recovery_ack_with(&paths, &instance, &id, &runtime).is_err());
    runtime.script_success(
        "systemctl",
        &job_args,
        "8 unrelated.service start waiting
",
    );
    runtime.script_success(
        "crontab",
        &["-l"],
        &format!(
            "{CRON_BEGIN}
0 9 * * * '/bin/acct' warmup codex --all
{CRON_END}
"
        ),
    );
    assert!(warmup_recovery_ack_with(&paths, &instance, &id, &runtime).is_err());
    assert!(pending_state(&runtime)
        .get("pending_native_transition")
        .is_some());
    no_crontab(&runtime);
    let result = warmup_recovery_ack_with(&paths, &instance, &id, &runtime).unwrap();
    assert!(!result.enabled);
    assert!(pending_state(&runtime)
        .get("pending_native_transition")
        .is_none());
    assert!(pending_state(&runtime)["active"].is_null());
    assert!(runtime
        .calls("systemctl")
        .iter()
        .all(
            |c| native_schedule_effect(&c.program, &c.args, c.stdin.is_some())
                == NativeScheduleEffect::ReadOnly
        ));
    assert!(runtime.calls("crontab").iter().all(|c| c.args == ["-l"]));
}

#[test]
fn scheduler_definite_native_not_started_closes_marker_without_rearming_old_dispatch() {
    let tmp = tempdir();
    let paths = paths(&tmp);
    let first = MockRuntime::windows();
    first.allow("schtasks.exe");
    let old = warmup_enable_with(&paths, WarmupScheduleRequest::default(), &first).unwrap();
    let old_ticket = split_windows_command(old.command.as_deref().unwrap())
        .last()
        .unwrap()
        .clone();
    let mut missing = MockRuntime::windows();
    missing.lock_dir = first.lock_dir.clone();
    missing.mark_unavailable("schtasks.exe");
    let err = warmup_enable_with(&paths, WarmupScheduleRequest::default(), &missing).unwrap_err();
    assert!(
        matches!(err, CoreError::Io(ref e) if e.kind() == std::io::ErrorKind::NotFound),
        "{err}"
    );
    let state = pending_state(&missing);
    assert!(state.get("pending_native_transition").is_none());
    assert!(state["active"].is_null());
    assert!(fleet::gate(&paths, &missing, Some(&old_ticket)).is_err());
}
