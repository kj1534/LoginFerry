use std::{
    cell::RefCell,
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
    exe: PathBuf,
    home: PathBuf,
    lock_dir: PathBuf,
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
    fn platform(&self) -> SchedulePlatform {
        self.platform.expect("mock platform")
    }

    fn exe_path(&self) -> Result<PathBuf, CoreError> {
        Ok(self.exe.clone())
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

    fn lock_dir(&self) -> PathBuf {
        self.lock_dir.clone()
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
        jitter_mins: 0,
        schedule: Schedule::Interval(240),
        targets: Targets::Accounts(vec!["alpha".into(), "beta".into()]),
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
        jitter_mins: 0,
        schedule: Schedule::Interval(240),
        targets: Targets::All,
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
        assert!(call.args[4].contains("warmup codex --all"));
        assert_eq!(call.args[5..], args(&trigger)[..]);
        assert!(data.enabled);
        assert_eq!(data.backend, Some(ScheduleBackend::Schtasks));
        assert_eq!(data.task_name.as_deref(), Some(TASK_NAME));
        assert_eq!(data.interval_mins, Some(mins));
        assert_eq!(data.cron, None);
        assert!(data.all);
        assert_eq!(data.command.as_deref(), Some(call.args[4].as_str()));
        assert_eq!(data.warning, None);
    }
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
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");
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
    assert_eq!(
        split_systemd_command(&exec),
        args(&[
            "/usr/local/bin/acct",
            "--json",
            "--data-dir",
            &paths.data_dir.display().to_string(),
            "warmup",
            "codex",
            "alpha",
        ])
    );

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
    assert!(stdin.contains("'warmup' 'codex' '--all' >/dev/null 2>&1"));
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
fn run_captured_times_out_when_a_grandchild_keeps_the_pipe_open() {
    // A scheduler wrapper that starts the real work in the background exits at
    // once, but the grandchild inherits stdout: the reader then never sees EOF,
    // so only the shared deadline can end the call.
    let (program, arguments) = pipe_holding_child();
    let mut command = std::process::Command::new(&program);
    command.args(&arguments);
    let start = Instant::now();
    let error = RealRuntime
        .run_captured_within(&program, command, start + Duration::from_millis(500))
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
        )
        .unwrap_err();
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "blocked for {:?} past the deadline",
        start.elapsed()
    );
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
        .run_with_stdin_within(&program, command, &input, start + Duration::from_secs(20))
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

    let lock_dir = runtime.lock_dir();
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
    let lock_dir = runtime.lock_dir();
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
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");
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
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");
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
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");
    // The systemd install is undone so the host keeps exactly one backend.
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
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");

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
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");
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
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");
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
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");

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
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");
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
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");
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
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");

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
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");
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
    assert!(matches!(error, CoreError::CommandFailed(_)), "{error}");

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
