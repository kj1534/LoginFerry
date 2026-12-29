//! Zero-daemon OS native scheduling for `acct warmup codex`.
//!
//! The schedule lives entirely in the host's own scheduler: the Windows Task
//! Scheduler, a systemd user timer, or a crontab marker block. Only a fully
//! validated command line is written into those definitions, so no credential
//! can reach a task definition, unit file, or crontab entry.

use std::{
    collections::BTreeSet,
    ffi::OsStr,
    path::{Path, PathBuf},
    sync::mpsc,
    time::{Duration, Instant},
};

use acct_protocol::{
    valid_warmup_target_expectations, ScheduleBackend, ScheduleWarmupData, WarmupTargetExpectation,
};
mod fleet;
pub use fleet::{configure_warmup_fleet, run_warmup, WarmupInvocation};
mod reset;
pub use reset::{observe_reset_quota, run_reset_warmup};

use crate::{
    codex::{
        headless::{same_alias, validate_alias, Headless},
        identity::parse_auth,
    },
    paths::Paths,
    vault::{resolved_root, OperationLock},
    CoreError,
};

const TASK_NAME: &str = "AccountSwitcher-Warmup-Codex";
const WINDOWS_LAUNCHER: &str = "acct-scheduled.exe";
const SYSTEMD_SERVICE: &str = "acct-warmup-codex.service";
const SYSTEMD_TIMER: &str = "acct-warmup-codex.timer";
const CRON_BEGIN: &str = "# BEGIN AccountSwitcher-Warmup-Codex";
const CRON_END: &str = "# END AccountSwitcher-Warmup-Codex";
const DEFAULT_INTERVAL_MINS: u32 = 240;
const RESET_TICK_MINS: u32 = 5;
const MAX_RESET_DELAY_MINS: u32 = 300;
const MAX_INTERVAL_MINS: u32 = 7 * 24 * 60;
const WINDOWS_MAX_INTERVAL_MINS: u32 = 24 * 60;
const LINGER_WARNING: &str =
    "User systemd linger is disabled; the timer runs only while the user is logged in";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
/// Cap on each captured stream, so a misbehaving scheduler cannot exhaust memory.
const MAX_CAPTURED_OUTPUT: u64 = 4 * 1024 * 1024;

/// A validated warmup schedule request, as accepted by `acct schedule`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WarmupScheduleRequest {
    pub after_reset: bool,
    pub jitter_mins: u32,
    pub interval_mins: Option<u32>,
    pub cron: Option<String>,
    pub accounts: Vec<String>,
    pub all: bool,
    /// UI confirmation binds the exact reviewed roster. Absent only for a
    /// deliberate direct CLI enable using the target's current local roster.
    pub expected_targets: Option<Vec<WarmupTargetExpectation>>,
}

/// Which OS scheduler backend is in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulePlatform {
    Windows,
    Linux,
}

/// Captured result of a scheduler command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Host operations the scheduling backends rely on.
///
/// Tests substitute a recording mock so the Windows, systemd, and crontab
/// flows are exercised deterministically without touching the host scheduler.
pub trait ScheduleRuntime {
    fn platform(&self) -> SchedulePlatform;
    fn exe_path(&self) -> Result<PathBuf, CoreError>;
    fn windows_scheduled_exe(&self, exe: &Path) -> Result<PathBuf, CoreError> {
        let launcher = windows_scheduled_exe(exe)?;
        verify_scheduled_version(&launcher, "acct-scheduled")?;
        Ok(launcher)
    }
    fn home_dir(&self) -> Result<PathBuf, CoreError>;
    fn config_home(&self) -> Option<PathBuf>;
    fn run(
        &self,
        program: &str,
        args: &[String],
        stdin: Option<&str>,
    ) -> Result<RunOutput, CoreError>;
    fn read_file(&self, path: &Path) -> Result<Option<String>, CoreError>;
    fn write_file(&self, path: &Path, contents: &str) -> Result<(), CoreError>;
    fn remove_file(&self, path: &Path) -> Result<(), CoreError>;
    fn linger_enabled(&self) -> Option<bool>;
    /// Directory holding the OS principal's scheduler lock and fleet state.
    /// Independent of account data, config annotations and shell HOME/LOCALAPPDATA.
    fn lock_dir(&self) -> Result<PathBuf, CoreError>;
    /// The former environment-derived location is evidence only, never a
    /// fallback authority or a migration source.
    fn legacy_lock_dir(&self) -> Option<PathBuf> {
        None
    }
    fn verify_native_scope(&self) -> Result<(), CoreError> {
        Ok(())
    }
    fn fleet_machine_id(&self) -> Result<String, CoreError> {
        fleet::local_machine_id()
    }
    fn native_boot_generation(&self) -> Result<[u8; 32], CoreError> {
        crate::app::intent_context::boot_generation()
    }
}

pub fn warmup_status(paths: &Paths) -> Result<ScheduleWarmupData, CoreError> {
    warmup_status_with(paths, &RealRuntime)
}

pub fn warmup_enable(
    paths: &Paths,
    request: WarmupScheduleRequest,
) -> Result<ScheduleWarmupData, CoreError> {
    warmup_enable_with(paths, request, &RealRuntime)
}

pub fn warmup_disable(paths: &Paths) -> Result<ScheduleWarmupData, CoreError> {
    warmup_disable_with(paths, &RealRuntime)
}

/// Local, explicitly reviewed acknowledgement only. This does not mutate the
/// native scheduler, restore a plan or dispatch a warmup.
pub fn warmup_recovery_ack(
    paths: &Paths,
    expect_instance: &str,
    transition_id: &str,
) -> Result<ScheduleWarmupData, CoreError> {
    warmup_recovery_ack_with(paths, expect_instance, transition_id, &RealRuntime)
}
fn warmup_recovery_ack_with(
    paths: &Paths,
    expect_instance: &str,
    transition_id: &str,
    runtime: &dyn ScheduleRuntime,
) -> Result<ScheduleWarmupData, CoreError> {
    let root = resolved_root(&runtime.lock_dir()?)?;
    let _guard = OperationLock::at(&root, "schedule.lock")?;
    let pending = fleet::pending_for_ack(paths, runtime, expect_instance, transition_id)?;
    let notice = fleet::pending_notice(runtime)?
        .ok_or_else(|| CoreError::blocked("No unresolved scheduler transition was found"))?;
    let absent = (|| {
        verify_scheduler_scope(runtime, &root)?;
        native_warmup_absent(runtime)
    })();
    match absent {
        Ok(true) => {}
        Ok(false) => return Err(CoreError::RecoveryRequired(format!("The original native warmup task, unit, cron block or pending job was not confirmed absent. {notice}"))),
        Err(error) => return Err(CoreError::RecoveryRequired(format!("The original native scheduler could not be confirmed absent ({error}). {notice}"))),
    }
    let fleet = fleet::acknowledge(runtime, expect_instance, &pending)?;
    let backend = match runtime.platform() {
        SchedulePlatform::Windows => ScheduleBackend::Schtasks,
        SchedulePlatform::Linux => ScheduleBackend::SystemdUser,
    };
    let mut result = disabled_data(backend, TASK_NAME);
    result.backend = None;
    result.task_name = None;
    result.scheduler_id = Some(expect_instance.to_owned());
    result.fleet = fleet;
    append_warning(&mut result, "Reviewed unresolved transition acknowledged after a new OS boot and native task absence. Dispatch remains disarmed. Re-enable explicitly if desired.");
    Ok(result)
}

fn native_warmup_absent(runtime: &dyn ScheduleRuntime) -> Result<bool, CoreError> {
    match runtime.platform() {
        SchedulePlatform::Windows => recovery_windows_task_absent(runtime),
        SchedulePlatform::Linux => {
            if !systemd_warmup_absent(runtime)? {
                return Ok(false);
            }
            // A missing crontab executable is not proof that old crontab
            // state is absent. Require a real read result for recovery.
            let output = runtime.run("crontab", &["-l".into()], None)?;
            if !output.success && !no_crontab(&output) {
                return Err(CoreError::blocked(
                    "Could not confirm the original native crontab",
                ));
            }
            if output.success {
                if crontab_block(&output.stdout)?.is_some() {
                    Err(CoreError::blocked(
                        "The original LoginFerry warmup crontab block remains present",
                    ))
                } else {
                    Ok(true)
                }
            } else {
                Ok(true)
            }
        }
    }
}
fn recovery_windows_task_absent(runtime: &dyn ScheduleRuntime) -> Result<bool, CoreError> {
    let output = runtime.run(
        "schtasks.exe",
        &["/Query".into(), "/FO".into(), "CSV".into(), "/NH".into()],
        None,
    )?;
    if !output.success {
        return Err(CoreError::blocked(
            "Could not confirm the local Windows native task list",
        ));
    }
    // Do not mistake malformed/localized text for an empty successful list.
    // Only the quoted first CSV field is needed; embedded double quotes are
    // escaped according to CSV rules.
    for line in output.stdout.lines().filter(|line| !line.trim().is_empty()) {
        let mut chars = line.trim().chars().peekable();
        if chars.next() != Some('"') {
            return Err(CoreError::blocked(
                "The local Windows task list could not be safely parsed",
            ));
        }
        let mut name = String::new();
        loop {
            match chars.next() {
                Some('"') if chars.peek() == Some(&'"') => {
                    chars.next();
                    name.push('"');
                }
                Some('"') => break,
                Some(ch) => name.push(ch),
                None => {
                    return Err(CoreError::blocked(
                        "The local Windows task list could not be safely parsed",
                    ))
                }
            }
        }
        if name.is_empty() || chars.next() != Some(',') {
            return Err(CoreError::blocked(
                "The local Windows task list could not be safely parsed",
            ));
        }
        if name
            .trim_start_matches('\\')
            .eq_ignore_ascii_case(TASK_NAME)
        {
            return Err(CoreError::blocked(
                "The original LoginFerry Windows task remains registered",
            ));
        }
    }
    Ok(true)
}
fn systemd_warmup_absent(runtime: &dyn ScheduleRuntime) -> Result<bool, CoreError> {
    let dir = systemd_unit_dir(runtime)?;
    for unit in [SYSTEMD_TIMER, SYSTEMD_SERVICE] {
        if runtime.read_file(&dir.join(unit))?.is_some() {
            return Err(CoreError::blocked(format!(
                "The original systemd unit {unit} remains installed"
            )));
        }
    }
    // An explicitly unavailable user manager has no running jobs. A missing
    // query binary, however, is not positive evidence about a previous task.
    let probe = runtime.run(
        "systemctl",
        &["--user".into(), "show-environment".into()],
        None,
    )?;
    if !probe.success {
        if no_user_manager(&probe) {
            return Ok(true);
        }
        return Err(CoreError::blocked(
            "Could not confirm the original systemd user manager",
        ));
    }
    verify_linux_manager_scope(runtime, &dir)?;
    let output = runtime.run(
        "systemctl",
        &[
            "--user".into(),
            "list-jobs".into(),
            "--no-pager".into(),
            "--no-legend".into(),
            "--plain".into(),
        ],
        None,
    )?;
    if !output.success {
        return Err(CoreError::blocked(
            "Could not confirm the systemd user job list",
        ));
    }
    for line in output.stdout.lines().filter(|line| !line.trim().is_empty()) {
        let mut fields = line.split_whitespace();
        if fields
            .next()
            .and_then(|id| id.parse::<u64>().ok())
            .is_none()
        {
            return Err(CoreError::blocked(
                "The systemd user job list could not be safely parsed",
            ));
        }
        let unit = fields.next().ok_or_else(|| {
            CoreError::blocked("The systemd user job list could not be safely parsed")
        })?;
        if fields.next().is_none() || fields.next().is_none() {
            return Err(CoreError::blocked(
                "The systemd user job list could not be safely parsed",
            ));
        }
        if unit == SYSTEMD_TIMER || unit == SYSTEMD_SERVICE {
            return Err(CoreError::blocked(format!(
                "The original systemd job for {unit} remains present"
            )));
        }
    }
    Ok(true)
}

pub fn warmup_status_with(
    paths: &Paths,
    runtime: &dyn ScheduleRuntime,
) -> Result<ScheduleWarmupData, CoreError> {
    let root = resolved_root(&runtime.lock_dir()?)?;
    let _guard = OperationLock::shared_if_present(&root, "schedule.lock")?;
    let pending = fleet::pending_notice(runtime)?;
    let result = (|| {
        verify_scheduler_scope(runtime, &root)?;
        let mut status = match runtime.platform() {
            SchedulePlatform::Windows => windows_status(runtime),
            SchedulePlatform::Linux => linux_status(runtime),
        }?;
        status.scheduler_id = fleet::scheduler_id(runtime).ok();
        fleet::reconcile_status(paths, runtime, &mut status)?;
        if pending.is_none() {
            reset::reconcile_status(paths, &mut status, runtime);
        }
        Ok(status)
    })();
    result.map_err(|error: CoreError| match pending {
        Some(notice) => CoreError::RecoveryRequired(format!(
            "{notice} Current native status could not be confirmed ({error})"
        )),
        None => error,
    })
}

fn append_warning(status: &mut ScheduleWarmupData, message: &str) {
    status.warning = Some(match status.warning.take() {
        Some(previous) => format!("{previous}; {message}"),
        None => message.into(),
    });
}

pub fn warmup_enable_with(
    paths: &Paths,
    request: WarmupScheduleRequest,
    runtime: &dyn ScheduleRuntime,
) -> Result<ScheduleWarmupData, CoreError> {
    let platform = runtime.platform();
    let exe = absolute_path(&runtime.exe_path()?, platform)?;
    let data_dir = absolute_path(&paths.data_dir, platform)?;
    // Reject unsupported scheduler path syntax before the new binding capture
    // touches any account-directory or data-directory paths.
    validate_token("acct executable path", exe.as_os_str())?;
    validate_token("data directory", data_dir.as_os_str())?;
    let mut plan = Plan::new(paths, request)?;
    let exe = if platform == SchedulePlatform::Windows {
        runtime.windows_scheduled_exe(&exe)?
    } else {
        exe
    };
    let _lock = schedule_lock(runtime)?;
    let stage = fleet::stage_plan(paths, runtime, &mut plan)?;
    // No native write has occurred yet. A failed command/ledger preparation can
    // close this exact marker while keeping dispatch revoked.
    let command = match scheduled_command(&exe, &data_dir, &plan) {
        Ok(command) => command,
        Err(error) => return Err(close_failed_stage(runtime, &stage, error)),
    };
    let transition = match reset::prepare_transition(paths, Some(&plan)) {
        Ok(transition) => transition,
        Err(error) => return Err(close_failed_stage(runtime, &stage, error)),
    };
    let tracked = match NativeMutationTracker::new(runtime, &stage) {
        Ok(tracked) => tracked,
        Err(error) => return Err(close_failed_stage(runtime, &stage, error)),
    };
    let native = match platform {
        SchedulePlatform::Windows => {
            windows_enable(&tracked, &plan, &windows_command_line(&command))
        }
        SchedulePlatform::Linux => linux_enable(&tracked, &plan, &command),
    };
    let mut result = match native {
        Ok(result) => result,
        Err(error) => {
            return Err(finish_failed_native_stage(
                paths,
                runtime,
                &stage,
                transition.as_ref(),
                &tracked,
                error,
            ))
        }
    };
    if let Some(transition) = transition {
        if transition.activate().is_err() {
            if transition.disarm().is_ok() {
                append_warning(&mut result, "Native plan installed, but reset ledger activation failed; scheduled dispatch is blocked. Repair the data directory and re-enable.");
                // A known native install must not activate a failed reset ledger.
                result.scheduler_id = fleet::scheduler_id(runtime).ok();
                result.fleet = fleet::finish_transition(runtime, &stage, None)?;
                return Ok(result);
            } else {
                match disable_native(&tracked) {
                    Ok(_) => return Err(close_failed_stage(runtime, &stage, CoreError::blocked("Reset ledger activation failed; the native task was disabled to prevent uncertain execution. Re-enable after repairing the data directory."))),
                    Err(error) => return Err(CoreError::RecoveryRequired(format!("Reset ledger activation and native task removal were not confirmed ({error}). {}", stage.notice()))),
                }
            }
        }
    }
    result.scheduler_id = fleet::scheduler_id(runtime).ok();
    result.fleet = fleet::finish_transition(runtime, &stage, Some(&plan))?;
    describe_bindings(&mut result, &plan);
    Ok(result)
}

/// Serialize schedule transitions on the per-user scheduler lock so two
/// commands cannot interleave their backend cleanup and leave the host with
/// both backends or neither.
fn schedule_lock(runtime: &dyn ScheduleRuntime) -> Result<OperationLock, CoreError> {
    let dir = resolved_root(&runtime.lock_dir()?)?;
    let guard = OperationLock::at(&dir, "schedule.lock")?;
    fleet::require_clear(runtime)?;
    verify_scheduler_scope(runtime, &dir)?;
    Ok(guard)
}

fn verify_scheduler_scope(runtime: &dyn ScheduleRuntime, root: &Path) -> Result<(), CoreError> {
    if let Some(former) = runtime.legacy_lock_dir() {
        reject_foreign_scheduler_files(
            root,
            &former,
            &["schedule.lock", fleet::STATE],
            "An earlier warmup scheduler record or lock is in a different profile directory. Stop the old timer and any running warmup, reconcile and explicitly retire the old fleet membership/record, then read this OS user's scheduler again. No authority was copied.",
        )?;
    }
    runtime.verify_native_scope()
}

/// Check only known metadata. Never read or copy an alternate root's authority,
/// task, ledger or account contents, and never treat an inspection error as absence.
fn reject_foreign_scheduler_files(
    expected: &Path,
    former: &Path,
    names: &[&str],
    message: &str,
) -> Result<(), CoreError> {
    let blocked = || CoreError::blocked(message);
    if !former.is_absolute() {
        return Err(blocked());
    }
    let former = resolved_root(former).map_err(|_| blocked())?;
    let expected = resolved_root(expected).map_err(|_| blocked())?;
    if former == expected {
        return Ok(());
    }
    for name in names {
        let path = former.join(name);
        crate::vault::check_file(&path).map_err(|_| blocked())?;
        if path.try_exists().map_err(|_| blocked())? {
            return Err(blocked());
        }
    }
    Ok(())
}

/// The Windows base is the current token's LocalAppData known folder; Unix
/// uses the effective UID's passwd home. Keep the ordinary existing layout so
/// its fleet instance and consumed occurrence history do not change on upgrade.
fn scheduler_root_from_base(base: &Path, platform: SchedulePlatform) -> PathBuf {
    match platform {
        SchedulePlatform::Windows => base.join("AccountSwitcher"),
        SchedulePlatform::Linux => base.join(".local/share/account-switcher"),
    }
}

pub(crate) fn principal_scheduler_root() -> Result<PathBuf, CoreError> {
    #[cfg(windows)]
    let (base, platform) = (
        crate::paths::known_folder(windows_sys::core::GUID::from_u128(
            0xf1b32785_6fba_4fcf_9d55_7b8e7f157091,
        ))?,
        SchedulePlatform::Windows,
    );
    #[cfg(unix)]
    let (base, platform) = (
        crate::paths::os_home()?.canonicalize()?,
        SchedulePlatform::Linux,
    );
    if !base.is_absolute() {
        return Err(CoreError::blocked(
            "Cannot resolve the OS user's scheduler directory",
        ));
    }
    resolved_root(&scheduler_root_from_base(&base, platform))
}

fn verify_linux_manager_scope(
    runtime: &dyn ScheduleRuntime,
    expected_dir: &Path,
) -> Result<(), CoreError> {
    if !systemd_probe(runtime)? {
        return Ok(());
    }
    let blocked = || {
        CoreError::blocked(
        "The systemd user manager has an unknown or non-default warmup unit. Inspect its actual unit files and disable the old timer before re-enabling this scheduler.",
    )
    };
    for name in [SYSTEMD_TIMER, SYSTEMD_SERVICE] {
        let output = runtime.run(
            "systemctl",
            &[
                "--user".into(),
                "show".into(),
                "--all".into(),
                "--property=LoadState".into(),
                "--property=FragmentPath".into(),
                "--property=DropInPaths".into(),
                name.into(),
            ],
            None,
        )?;
        let mut loads = output
            .stdout
            .lines()
            .filter_map(|line| line.strip_prefix("LoadState="));
        let mut fragments = output
            .stdout
            .lines()
            .filter_map(|line| line.strip_prefix("FragmentPath="));
        let mut drop_ins = output
            .stdout
            .lines()
            .filter_map(|line| line.strip_prefix("DropInPaths="));
        let load = loads.next().ok_or_else(blocked)?;
        let fragment = fragments.next().ok_or_else(blocked)?;
        let drop_in_paths = drop_ins.next().ok_or_else(blocked)?;
        if loads.next().is_some() || fragments.next().is_some() || drop_ins.next().is_some() {
            return Err(blocked());
        }
        // A valid primary fragment does not prove its effective ExecStart,
        // trigger or stop behavior if another unit fragment overrides it.
        if !drop_in_paths.is_empty() {
            return Err(CoreError::blocked(
                "The systemd warmup unit has effective drop-in overrides. Inspect those overrides and stop/reconcile the old timer before re-enabling. No override was removed.",
            ));
        }
        if load == "not-found" && fragment.is_empty() {
            continue;
        }
        let path = Path::new(fragment);
        let expected = expected_dir.join(name);
        if !output.success
            || load != "loaded"
            || !path.is_absolute()
            || resolved_root(path).map_err(|_| blocked())?
                != resolved_root(&expected).map_err(|_| blocked())?
        {
            return Err(blocked());
        }
        crate::vault::check_file(&expected).map_err(|_| blocked())?;
        if !expected.try_exists().map_err(|_| blocked())? {
            return Err(blocked());
        }
    }
    Ok(())
}

fn verify_linux_config_scope(
    principal_home: &Path,
    former_home: Option<&Path>,
    xdg_config: Option<&Path>,
) -> Result<(), CoreError> {
    let expected = principal_home.join(".config");
    if let Some(xdg) = xdg_config {
        if !xdg.is_absolute() || resolved_root(xdg)? != resolved_root(&expected)? {
            return Err(CoreError::blocked(
                "This user has a non-default XDG_CONFIG_HOME. The warmup timer requires the OS user's default systemd unit directory; inspect and remove any old timer before using that directory. No scheduler changes were made.",
            ));
        }
    }
    if let Some(home) = former_home {
        reject_foreign_scheduler_files(
            &expected.join("systemd/user"),
            &home.join(".config/systemd/user"),
            &[SYSTEMD_TIMER, SYSTEMD_SERVICE],
            "Warmup units exist or could not be safely checked in the former HOME directory. Stop and reconcile those units before using the OS user's default scheduler.",
        )?;
    }
    Ok(())
}

pub fn warmup_disable_with(
    paths: &Paths,
    runtime: &dyn ScheduleRuntime,
) -> Result<ScheduleWarmupData, CoreError> {
    let _lock = schedule_lock(runtime)?;
    let stage = fleet::stage_disable(paths, runtime)?;
    let transition = match reset::prepare_transition(paths, None) {
        Ok(transition) => transition,
        Err(error) => return Err(close_failed_stage(runtime, &stage, error)),
    };
    let tracked = match NativeMutationTracker::new(runtime, &stage) {
        Ok(tracked) => tracked,
        Err(error) => return Err(close_failed_stage(runtime, &stage, error)),
    };
    let mut result = match disable_native(&tracked) {
        Ok(result) => result,
        Err(error) => {
            return Err(finish_failed_native_stage(
                paths,
                runtime,
                &stage,
                transition.as_ref(),
                &tracked,
                error,
            ))
        }
    };
    result.scheduler_id = fleet::scheduler_id(runtime).ok();
    result.fleet = fleet::finish_transition(runtime, &stage, None)?;
    Ok(result)
}

// Track whether any native writer may actually have run. A typed pre-target
// Io failure on a mutation command cannot by itself be a started request;
// file operations may partially succeed before returning an error.
struct NativeMutationTracker<'a> {
    inner: &'a dyn ScheduleRuntime,
    attempted: std::cell::Cell<bool>,
    systemd_absent_before: std::cell::Cell<bool>,
    systemd_touched: std::cell::Cell<bool>,
    // For a previously active Windows plan retain the exact pre-mutation
    // task XML. A parsed command alone cannot prove complete rollback.
    windows_before: Option<String>,
}
impl<'a> NativeMutationTracker<'a> {
    fn new(
        inner: &'a dyn ScheduleRuntime,
        stage: &fleet::NativeTransition,
    ) -> Result<Self, CoreError> {
        let windows_before =
            if stage.previous.is_some() && inner.platform() == SchedulePlatform::Windows {
                match windows_transition_xml(inner) {
                    Ok(value) => value,
                    Err(error @ CoreError::RecoveryRequired(_)) => return Err(error),
                    Err(_) => None,
                }
            } else {
                None
            };
        Ok(Self {
            inner,
            attempted: std::cell::Cell::new(false),
            systemd_absent_before: std::cell::Cell::new(false),
            systemd_touched: std::cell::Cell::new(false),
            windows_before,
        })
    }
}
impl ScheduleRuntime for NativeMutationTracker<'_> {
    fn platform(&self) -> SchedulePlatform {
        self.inner.platform()
    }
    fn exe_path(&self) -> Result<PathBuf, CoreError> {
        self.inner.exe_path()
    }
    fn windows_scheduled_exe(&self, exe: &Path) -> Result<PathBuf, CoreError> {
        self.inner.windows_scheduled_exe(exe)
    }
    fn home_dir(&self) -> Result<PathBuf, CoreError> {
        self.inner.home_dir()
    }
    fn config_home(&self) -> Option<PathBuf> {
        self.inner.config_home()
    }
    fn run(
        &self,
        program: &str,
        args: &[String],
        stdin: Option<&str>,
    ) -> Result<RunOutput, CoreError> {
        let result = self.inner.run(program, args, stdin);
        if !self.attempted.get()
            && program == "systemctl"
            && args == ["--user", "show-environment"]
            && stdin.is_none()
        {
            // Within this same transition, an explicitly missing backend
            // which was never changed need not become a new recovery gate.
            let absent = match &result {
                Err(CoreError::Io(error)) => error.kind() == std::io::ErrorKind::NotFound,
                Ok(output) => !output.success && no_user_manager(output),
                _ => false,
            };
            self.systemd_absent_before.set(absent);
        }
        if native_schedule_effect(program, args, stdin.is_some()) == NativeScheduleEffect::Mutation
            && !matches!(&result, Err(CoreError::Io(_)))
        {
            self.attempted.set(true);
            if program == "systemctl" {
                self.systemd_touched.set(true);
            }
        }
        result
    }
    fn read_file(&self, path: &Path) -> Result<Option<String>, CoreError> {
        self.inner.read_file(path)
    }
    fn write_file(&self, path: &Path, contents: &str) -> Result<(), CoreError> {
        self.attempted.set(true);
        self.systemd_touched.set(true);
        self.inner.write_file(path, contents)
    }
    fn remove_file(&self, path: &Path) -> Result<(), CoreError> {
        self.attempted.set(true);
        self.systemd_touched.set(true);
        self.inner.remove_file(path)
    }
    fn linger_enabled(&self) -> Option<bool> {
        self.inner.linger_enabled()
    }
    fn lock_dir(&self) -> Result<PathBuf, CoreError> {
        self.inner.lock_dir()
    }
    fn legacy_lock_dir(&self) -> Option<PathBuf> {
        self.inner.legacy_lock_dir()
    }
    fn verify_native_scope(&self) -> Result<(), CoreError> {
        self.inner.verify_native_scope()
    }
    fn fleet_machine_id(&self) -> Result<String, CoreError> {
        self.inner.fleet_machine_id()
    }
    fn native_boot_generation(&self) -> Result<[u8; 32], CoreError> {
        self.inner.native_boot_generation()
    }
}

fn close_failed_stage(
    runtime: &dyn ScheduleRuntime,
    stage: &fleet::NativeTransition,
    error: CoreError,
) -> CoreError {
    match fleet::finish_transition(runtime, stage, None) {
        Ok(_) => error,
        Err(close) => CoreError::RecoveryRequired(format!(
            "{error}; could not confirm the end of the original scheduler transition ({close}). {}",
            stage.notice()
        )),
    }
}
fn finish_failed_native_stage(
    paths: &Paths,
    runtime: &dyn ScheduleRuntime,
    stage: &fleet::NativeTransition,
    reset: Option<&reset::Transition>,
    tracked: &NativeMutationTracker<'_>,
    error: CoreError,
) -> CoreError {
    let attempted = tracked.attempted.get();
    if !attempted {
        // A read-only preflight failure (even with an unknown query exit) or
        // definite pre-target failure has not started a native mutation.
        let error = restore_reset_after_failure(paths, runtime, reset, error);
        return close_failed_stage(runtime, stage, error);
    }
    if matches!(&error, CoreError::RecoveryRequired(_)) {
        return CoreError::RecoveryRequired(format!("{error}. {}", stage.notice()));
    }
    // A known nonzero result alone is not an exact rollback proof.
    match previous_native_confirmed(paths, runtime, stage, tracked) {
        Ok(true) => {}
        Err(proof @ CoreError::RecoveryRequired(_)) => {
            return CoreError::RecoveryRequired(format!(
                "{error}; rollback observation was unconfirmed ({proof}). {}",
                stage.notice()
            ))
        }
        Ok(false) | Err(_) => {
            return CoreError::RecoveryRequired(format!("{error}. {}", stage.notice()))
        }
    }
    let error = restore_reset_after_failure(paths, runtime, reset, error);
    if attempted && matches!(&error, CoreError::RecoveryRequired(_)) {
        return CoreError::RecoveryRequired(format!("{error}. {}", stage.notice()));
    }
    close_failed_stage(runtime, stage, error)
}
fn windows_transition_xml(runtime: &dyn ScheduleRuntime) -> Result<Option<String>, CoreError> {
    let output = runtime.run(
        "schtasks.exe",
        &[
            "/Query".into(),
            "/TN".into(),
            TASK_NAME.into(),
            "/XML".into(),
        ],
        None,
    )?;
    if output.success && output.stdout.contains("<Task") {
        Ok(Some(output.stdout))
    } else if !output.success && recovery_windows_task_absent(runtime)? {
        Ok(None)
    } else {
        Err(CoreError::blocked(
            "The original Windows task XML could not be confirmed",
        ))
    }
}
fn previous_native_confirmed(
    paths: &Paths,
    runtime: &dyn ScheduleRuntime,
    stage: &fleet::NativeTransition,
    tracked: &NativeMutationTracker<'_>,
) -> Result<bool, CoreError> {
    let Some((plan, original_dir)) = &stage.previous else {
        return native_warmup_absent(runtime);
    };
    if &resolved_root(&paths.data_dir)? != original_dir {
        return Ok(false);
    }
    let matches = |actual: &ScheduleWarmupData| -> Result<bool, CoreError> {
        Ok(actual.enabled
            && fleet::cadence_matches(&plan.schedule, actual)
            && reset::matches_native_command(
                paths,
                actual,
                plan,
                runtime.platform(),
                &reset::expected_task_executable(runtime)?,
            )?)
    };
    match runtime.platform() {
        SchedulePlatform::Windows => {
            let Some(before) = tracked.windows_before.as_deref() else {
                return Ok(false);
            };
            let Some(after) = windows_transition_xml(runtime)? else {
                return Ok(false);
            };
            Ok(after == before && matches(&parse_task_xml(&after))?)
        }
        SchedulePlatform::Linux => {
            // A file read cannot prove that a systemd manager has finished
            // applying its original effective unit. Only a fully absent
            // systemd task/job plus an exact old crontab plan qualifies here.
            let untouched_absent =
                if tracked.systemd_absent_before.get() && !tracked.systemd_touched.get() {
                    let dir = systemd_unit_dir(runtime)?;
                    runtime.read_file(&dir.join(SYSTEMD_TIMER))?.is_none()
                        && runtime.read_file(&dir.join(SYSTEMD_SERVICE))?.is_none()
                        && !systemd_probe(runtime)?
                } else {
                    false
                };
            if !untouched_absent && !systemd_warmup_absent(runtime)? {
                return Ok(false);
            }
            matches(&crontab_status(runtime)?)
        }
    }
}

fn disable_native(runtime: &dyn ScheduleRuntime) -> Result<ScheduleWarmupData, CoreError> {
    match runtime.platform() {
        SchedulePlatform::Windows => windows_disable(runtime),
        SchedulePlatform::Linux => linux_disable(runtime),
    }
}

fn restore_reset_after_failure(
    paths: &Paths,
    runtime: &dyn ScheduleRuntime,
    transition: Option<&reset::Transition>,
    error: CoreError,
) -> CoreError {
    // A timeout with unconfirmed tree termination cannot authorize even a
    // readback-driven restoration: the original native mutation may continue.
    if matches!(&error, CoreError::RecoveryRequired(_)) {
        return error;
    }
    let Some(transition) = transition else {
        return error;
    };
    match transition.restore_if_unchanged(paths, runtime) {
        Ok(true) => error,
        Err(recovery @ CoreError::RecoveryRequired(_)) => CoreError::RecoveryRequired(format!(
            "{error}; reset restoration could not be confirmed ({recovery})"
        )),
        _ => {
            // The staged ledger is already disarmed. Do not re-arm it against an
            // unconfirmed scheduler state after a failed native transition.
            CoreError::blocked(format!("{error}; previous reset schedule was not safely restored. Check the native task and re-enable the reset plan."))
        }
    }
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// Characters that would let a token escape its quoting in a task definition,
/// unit file, or crontab line. Backslashes stay allowed for Windows paths.
const UNSAFE_TOKEN_CHARS: &[char] = &['"', '\'', '`', '$', '%', ';', '&', '|', '>', '<'];

fn invalid(message: impl Into<String>) -> CoreError {
    CoreError::InvalidArgs(message.into())
}

fn validate_token(label: &str, value: &OsStr) -> Result<String, CoreError> {
    let text = value
        .to_str()
        .ok_or_else(|| invalid(format!("The {label} must be valid UTF-8")))?;
    if text.is_empty() {
        return Err(invalid(format!("The {label} must not be empty")));
    }
    if text
        .chars()
        .any(|character| character.is_control() || UNSAFE_TOKEN_CHARS.contains(&character))
    {
        return Err(invalid(format!(
            "The {label} contains characters that are unsafe in a scheduled command"
        )));
    }
    Ok(text.to_string())
}

const CRON_RANGES: [(u32, u32); 5] = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)];
const CRON_FIELD_NAMES: [&str; 5] = ["minute", "hour", "day-of-month", "month", "day-of-week"];

/// A validated five-field cron expression, kept in its normalized text form.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct CronSpec {
    text: String,
    fields: [String; 5],
}

impl CronSpec {
    fn parse(raw: &str) -> Result<Self, CoreError> {
        if raw.chars().any(char::is_control) {
            return Err(invalid(
                "The cron expression must not contain control characters",
            ));
        }
        let text = raw.trim_matches(' ');
        if text.is_empty() {
            return Err(invalid("The cron expression is empty"));
        }
        if !text
            .chars()
            .all(|character| character.is_ascii_digit() || " */,-".contains(character))
        {
            return Err(invalid(
                "The cron expression may only use digits, `*`, `,`, `-`, and `/` in five space-separated fields",
            ));
        }
        let fields: Vec<&str> = text.split(' ').collect();
        if fields.len() != 5 || fields.iter().any(|field| field.is_empty()) {
            return Err(invalid(
                "The cron expression must have exactly five fields: minute hour day-of-month month day-of-week",
            ));
        }
        for (index, field) in fields.iter().enumerate() {
            validate_cron_field(field, index)?;
        }
        Ok(Self {
            text: text.to_string(),
            fields: [
                fields[0].to_string(),
                fields[1].to_string(),
                fields[2].to_string(),
                fields[3].to_string(),
                fields[4].to_string(),
            ],
        })
    }

    /// The subset of cron that Windows Task Scheduler and systemd timers can
    /// express without losing precision.
    fn shape(&self) -> Option<CronShape> {
        let [minute, hour, day, month, weekday] = &self.fields;
        if hour == "*" && day == "*" && month == "*" && weekday == "*" {
            if let Some(step) = star_step(minute) {
                return Some(CronShape::EveryMinutes { step });
            }
        }
        if day == "*" && month == "*" && weekday == "*" {
            if let (Some(minute), Some(step)) = (parse_cron_number(minute), star_step(hour)) {
                return Some(CronShape::EveryHours { minute, step });
            }
        }
        if day == "*" && month == "*" {
            if let (Some(minute), Some(hour)) = (parse_cron_number(minute), parse_cron_number(hour))
            {
                return match weekday.as_str() {
                    "*" => Some(CronShape::Daily { minute, hour }),
                    _ => parse_cron_number(weekday).map(|weekday| CronShape::Weekly {
                        minute,
                        hour,
                        weekday,
                    }),
                };
            }
        }
        if month == "*" && weekday == "*" {
            if let (Some(minute), Some(hour), Some(day)) = (
                parse_cron_number(minute),
                parse_cron_number(hour),
                parse_cron_number(day),
            ) {
                return Some(CronShape::Monthly { minute, hour, day });
            }
        }
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CronShape {
    EveryMinutes {
        step: u32,
    },
    EveryHours {
        minute: u32,
        step: u32,
    },
    Daily {
        minute: u32,
        hour: u32,
    },
    Weekly {
        minute: u32,
        hour: u32,
        weekday: u32,
    },
    Monthly {
        minute: u32,
        hour: u32,
        day: u32,
    },
}

impl CronShape {
    /// A day-of-month trigger has no `OnCalendar` form in the shapes this
    /// module round-trips, so such schedules fall back to `crontab`.
    fn systemd_supported(&self) -> bool {
        !matches!(self, Self::Monthly { .. })
    }
}

/// `*` means every value; `*/N` means every `N` values.
fn star_step(field: &str) -> Option<u32> {
    if field == "*" {
        return Some(1);
    }
    field
        .strip_prefix("*/")
        .and_then(parse_cron_number)
        .filter(|step| *step > 0)
}

fn parse_cron_number(value: &str) -> Option<u32> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn validate_cron_field(field: &str, index: usize) -> Result<(), CoreError> {
    let (min, max) = CRON_RANGES[index];
    for part in field.split(',') {
        validate_cron_part(part, min, max).map_err(|detail| {
            invalid(format!(
                "Invalid cron {} field `{field}`: {detail}",
                CRON_FIELD_NAMES[index]
            ))
        })?;
    }
    Ok(())
}

fn validate_cron_part(part: &str, min: u32, max: u32) -> Result<(), &'static str> {
    if part.is_empty() {
        return Err("empty list item");
    }
    let (base, step) = match part.split_once('/') {
        Some((base, step)) => (base, Some(step)),
        None => (part, None),
    };
    if let Some(step) = step {
        if parse_cron_number(step).is_none_or(|step| step == 0) {
            return Err("the step after `/` must be a positive number");
        }
    }
    if base == "*" {
        return Ok(());
    }
    let (start, end) = match base.split_once('-') {
        Some((start, end)) => (start, end),
        None => (base, base),
    };
    let start = parse_cron_number(start).ok_or("expected a number, `*`, or `a-b`")?;
    let end = parse_cron_number(end).ok_or("expected a number, `*`, or `a-b`")?;
    if start < min || end > max {
        return Err("value is outside the allowed range");
    }
    if start > end {
        return Err("the range start is greater than its end");
    }
    Ok(())
}

fn validate_interval(mins: u32) -> Result<u32, CoreError> {
    if !(1..=MAX_INTERVAL_MINS).contains(&mins) {
        return Err(invalid(format!(
            "`--interval-mins` must be between 1 and {MAX_INTERVAL_MINS}"
        )));
    }
    Ok(mins)
}

// ---------------------------------------------------------------------------
// Request plan
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum Schedule {
    Interval(u32),
    Cron(CronSpec),
}

impl Schedule {
    fn interval_mins(&self) -> Option<u32> {
        match self {
            Self::Interval(mins) => Some(*mins),
            Self::Cron(_) => None,
        }
    }

    fn cron_text(&self) -> Option<String> {
        match self {
            Self::Cron(spec) => Some(spec.text.clone()),
            Self::Interval(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum Targets {
    All,
    Accounts(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Plan {
    fleet_tick: Option<String>,
    after_reset: bool,
    jitter_mins: u32,
    schedule: Schedule,
    targets: Targets,
    // An absent field is a legacy, alias-only plan. It can be inspected or
    // disabled, never silently authorized against the current account roster.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bindings: Option<Vec<BoundSlot>>,
}

const MAX_BOUND_SLOTS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BoundSlot {
    alias: String,
    // Stable user+workspace digest; None is a registered slot for which a
    // complete login could not be established at the user's explicit enable.
    owner: Option<String>,
    // Digest of the canonical managed home, not a raw credential or token.
    home: String,
}

fn digest(value: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

fn digest_shape(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl BoundSlot {
    fn matches_digest(&self, alias: &str, owner: &str, home: &str) -> bool {
        same_alias(&self.alias, alias) && self.owner.as_deref() == Some(owner) && self.home == home
    }
    fn matches(&self, alias: &str, owner: &str, home: &str) -> bool {
        self.matches_digest(alias, owner, &digest(home))
    }
}

fn valid_bindings(targets: &Targets, bindings: &[BoundSlot]) -> bool {
    bindings.len() <= MAX_BOUND_SLOTS
        && bindings.iter().enumerate().all(|(i, binding)| {
            validate_alias(&binding.alias).is_ok()
                && digest_shape(&binding.home)
                && binding.owner.as_deref().is_none_or(digest_shape)
                && !bindings[..i]
                    .iter()
                    .any(|other| same_alias(&other.alias, &binding.alias))
        })
        && match targets {
            Targets::All => true,
            Targets::Accounts(aliases) => aliases.iter().eq(bindings.iter().map(|b| &b.alias)),
        }
}

const STALE_TARGETS: &str = "Scheduled warmup target identities or slot selection changed since review; refresh the account roster and confirm again.";

fn capture_bindings(
    paths: &Paths,
    targets: &Targets,
    expected: Option<&[WarmupTargetExpectation]>,
) -> Result<Vec<BoundSlot>, CoreError> {
    let headless = Headless::from_paths(paths)?;
    let aliases = match targets {
        Targets::All => headless
            .registered_slots()?
            .into_iter()
            .map(|(a, _)| a)
            .collect(),
        Targets::Accounts(names) => names.clone(),
    };
    if aliases.len() > MAX_BOUND_SLOTS {
        return Err(invalid(
            "Too many registered accounts; explicitly choose at most 256 slots",
        ));
    }
    if let Some(expected) = expected {
        if !valid_warmup_target_expectations(expected) {
            return Err(invalid("Invalid confirmed warmup target selection"));
        }
        if aliases.len() != expected.len()
            || aliases
                .iter()
                .any(|alias| !expected.iter().any(|t| &t.alias == alias))
        {
            return Err(CoreError::blocked(STALE_TARGETS));
        }
    }
    let mut bindings = Vec::with_capacity(aliases.len());
    for alias in aliases {
        // Capture the actual login under the same managed slot lock used by
        // native run/login/rename/remove/warmup. Never derive owner from alias.
        let _slot = headless.slot_lock(&alias)?;
        let home = headless.home(&alias)?;
        let owner = crate::vault::read_bytes(&home.join("auth.json"), true)?
            .as_deref()
            .and_then(|raw| parse_auth(raw).ok())
            .map(|identity| identity.owner());
        let binding = BoundSlot {
            alias,
            owner,
            home: digest(&crate::journal::home_string(&home)),
        };
        // Compare while the actual managed slot lock is held, before any
        // schedule/fleet/ledger mutation. A later replacement is also blocked
        // by the persisted binding at dispatch; never substitute a new owner.
        if let Some(expected) = expected {
            if !expected.iter().any(|t| {
                t.alias == binding.alias
                    && binding.owner.as_deref() == Some(t.owner.as_str())
                    && binding.home == t.home_sha256
            }) {
                return Err(CoreError::blocked(STALE_TARGETS));
            }
        }
        bindings.push(binding);
    }
    if expected.is_some() && matches!(targets, Targets::All) {
        let current = headless.registered_slots()?;
        if !current
            .iter()
            .map(|(a, _)| a)
            .eq(bindings.iter().map(|b| &b.alias))
        {
            return Err(CoreError::blocked(STALE_TARGETS));
        }
    }
    if !valid_bindings(targets, &bindings) {
        return Err(invalid("Invalid scheduled warmup target binding"));
    }
    Ok(bindings)
}

const REENABLE_BINDINGS: &str = "Scheduled dispatch is blocked: this native warmup plan has no confirmed target identities; re-enable it explicitly with the intended accounts. For an immediate independent request use --manual.";

fn describe_bindings(status: &mut ScheduleWarmupData, plan: &Plan) {
    if let Some(bindings) = &plan.bindings {
        let unknown = bindings.iter().filter(|b| b.owner.is_none()).count();
        if matches!(plan.targets, Targets::All) {
            append_warning(status, &format!("All is a fixed snapshot of {} registered slots at enable; newly added or renamed slots require re-enabling", bindings.len()));
        }
        if unknown > 0 {
            append_warning(status, &format!("{unknown} selected slot(s) have no confirmed login and cannot dispatch until explicitly re-enabled"));
        }
    }
}

impl Plan {
    fn new(paths: &Paths, request: WarmupScheduleRequest) -> Result<Self, CoreError> {
        let after_reset = request.after_reset;
        if after_reset && request.accounts.is_empty() && !request.all {
            return Err(invalid(
                "Explicitly select independent accounts or --all for reset-triggered warmup",
            ));
        }
        let schedule =
            match (request.interval_mins, request.cron) {
                (None, None) if after_reset => Schedule::Interval(RESET_TICK_MINS),
                _ if after_reset => return Err(invalid(
                    "Reset-triggered warmup uses its own five-minute check; omit interval and cron",
                )),
                (Some(_), Some(_)) => {
                    return Err(invalid(
                        "Specify either `--interval-mins` or `--cron`, not both",
                    ));
                }
                (Some(mins), None) => Schedule::Interval(validate_interval(mins)?),
                (None, Some(cron)) => Schedule::Cron(CronSpec::parse(&cron)?),
                (None, None) => Schedule::Interval(DEFAULT_INTERVAL_MINS),
            };
        let jitter_mins = request.jitter_mins;
        if after_reset && jitter_mins > MAX_RESET_DELAY_MINS {
            return Err(invalid(
                "Reset-triggered delay must be between 0 and 300 minutes",
            ));
        }
        if !after_reset
            && (jitter_mins > 1440
                || schedule
                    .interval_mins()
                    .is_some_and(|mins| jitter_mins >= mins))
        {
            return Err(invalid(
                "Random delay must be at most 1440 minutes and shorter than the repeat interval",
            ));
        }
        let targets = validate_targets(paths, request.accounts, request.all)?;
        let bindings = Some(capture_bindings(
            paths,
            &targets,
            request.expected_targets.as_deref(),
        )?);
        Ok(Self {
            fleet_tick: None,
            after_reset,
            schedule,
            targets,
            bindings,
            jitter_mins,
        })
    }
    fn confirmed_bindings(&self) -> Result<&[BoundSlot], CoreError> {
        self.bindings
            .as_deref()
            .filter(|b| valid_bindings(&self.targets, b))
            .ok_or_else(|| CoreError::blocked(REENABLE_BINDINGS))
    }
}

fn validate_targets(paths: &Paths, accounts: Vec<String>, all: bool) -> Result<Targets, CoreError> {
    if all && !accounts.is_empty() {
        return Err(invalid(
            "Specify either `--all` or account aliases, not both",
        ));
    }
    if all || accounts.is_empty() {
        return Ok(Targets::All);
    }
    let mut seen = BTreeSet::new();
    let accounts: Vec<String> = accounts
        .into_iter()
        .filter(|alias| seen.insert(alias.clone()))
        .collect();
    for alias in &accounts {
        validate_alias(alias)?;
    }
    let registered: BTreeSet<String> = Headless::from_paths(paths)?
        .registered_slots()?
        .into_iter()
        .map(|(alias, _)| alias)
        .collect();
    if let Some(missing) = accounts.iter().find(|alias| !registered.contains(*alias)) {
        return Err(invalid(format!(
            "Headless account `{missing}` is not registered"
        )));
    }
    Ok(Targets::Accounts(accounts))
}

// ---------------------------------------------------------------------------
// Command line
// ---------------------------------------------------------------------------

/// `acct --json --data-dir <dir> warmup codex <aliases|--all>`.
///
/// The schedule itself is not part of the command: it lives in the native
/// trigger so the CLI never sees scheduler-only flags.
fn scheduled_command(exe: &Path, data_dir: &Path, plan: &Plan) -> Result<Vec<String>, CoreError> {
    let mut command = vec![
        validate_token("acct executable path", exe.as_os_str())?,
        "--json".into(),
        "--data-dir".into(),
        validate_token("data directory", data_dir.as_os_str())?,
        "warmup".into(),
        "codex".into(),
    ];
    match &plan.targets {
        Targets::All => command.push("--all".into()),
        Targets::Accounts(accounts) => command.extend(accounts.iter().cloned()),
    }
    if plan.after_reset {
        command.push("--after-reset".into());
    }
    if plan.jitter_mins > 0 {
        command.push("--jitter-mins".into());
        command.push(plan.jitter_mins.to_string());
    }
    if let Some(ticket) = &plan.fleet_tick {
        command.extend(["--fleet-tick".into(), ticket.clone()]);
    }
    Ok(command)
}

fn regular_scheduled_binary(path: &Path) -> Result<(), CoreError> {
    crate::vault::reject_reparse_or_symlink(path)?;
    if !std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()) {
        return Err(CoreError::CommandFailed(
            "A required scheduled-launch binary is missing or is not a regular file. Update acct and its scheduler companion together.".into(),
        ));
    }
    Ok(())
}

fn windows_scheduled_exe(exe: &Path) -> Result<PathBuf, CoreError> {
    if !exe
        .file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| name.eq_ignore_ascii_case("acct.exe"))
    {
        return Err(invalid(
            "Windows scheduled launches require the installed acct.exe",
        ));
    }
    regular_scheduled_binary(exe)?;
    let launcher = exe.with_file_name(WINDOWS_LAUNCHER);
    regular_scheduled_binary(&launcher)?;
    Ok(launcher)
}

fn verify_scheduled_version(exe: &Path, product: &str) -> Result<(), CoreError> {
    let mut command = std::process::Command::new(exe);
    command.arg("--version");
    let (ok, stdout) = crate::process::output(&mut command, "scheduler version check", 5)?;
    if !ok
        || std::str::from_utf8(&stdout).ok().map(str::trim)
            != Some(format!("{product} {}", env!("CARGO_PKG_VERSION")).as_str())
    {
        return Err(CoreError::CommandFailed(
            "The scheduled-launch binaries are incompatible. Update acct and its scheduler companion together.".into(),
        ));
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn validate_windows_scheduled_args(args: &[String]) -> Result<(), CoreError> {
    let [json, data, dir, warmup, codex, rest @ ..] = args else {
        return Err(invalid("Invalid scheduled command"));
    };
    if json != "--json"
        || data != "--data-dir"
        || warmup != "warmup"
        || codex != "codex"
        || !Path::new(dir).is_absolute()
    {
        return Err(invalid("Invalid scheduled command"));
    }
    validate_token("data directory", OsStr::new(dir))?;
    let rest = if let [prefix @ .., flag, ticket] = rest {
        if flag == "--fleet-tick" {
            if !fleet::valid_id(ticket) {
                return Err(invalid("Invalid fleet plan ID"));
            }
            prefix
        } else {
            rest
        }
    } else {
        rest
    };
    let targets = if let [targets @ .., jitter, number] = rest {
        if jitter == "--jitter-mins" {
            if !number.parse::<u32>().is_ok_and(|n| (1..=1440).contains(&n)) {
                return Err(invalid("Invalid scheduled delay"));
            }
            targets
        } else {
            rest
        }
    } else {
        rest
    };
    let (targets, after_reset) =
        if let Some(targets) = targets.strip_suffix(&["--after-reset".to_string()]) {
            (targets, true)
        } else {
            (targets, false)
        };
    if after_reset
        && rest
            .last()
            .is_some_and(|s| s.parse::<u32>().is_ok_and(|n| n > MAX_RESET_DELAY_MINS))
        && rest.iter().any(|s| s == "--jitter-mins")
    {
        return Err(invalid("Invalid reset-triggered delay"));
    }
    if targets.len() == 1 && targets[0] == "--all" {
        return Ok(());
    }
    if targets.is_empty()
        || targets
            .iter()
            .any(|alias| alias.starts_with('-') || validate_alias(alias).is_err())
    {
        return Err(invalid("Invalid scheduled accounts"));
    }
    Ok(())
}

/// The windowless companion is limited to the scheduler's existing command.
/// It never searches PATH, accepts an executable argument, or logs child IO.
#[cfg(windows)]
pub fn run_windows_scheduled(
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Result<i32, CoreError> {
    use std::process::{Command, Stdio};
    let args = args
        .into_iter()
        .map(|arg| {
            arg.into_string()
                .map_err(|_| invalid("Invalid scheduled command"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    validate_windows_scheduled_args(&args)?;
    let launcher = std::env::current_exe()?;
    if !launcher
        .file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| name.eq_ignore_ascii_case(WINDOWS_LAUNCHER))
    {
        return Err(invalid("Invalid scheduled launcher"));
    }
    regular_scheduled_binary(&launcher)?;
    let acct = launcher.with_file_name("acct.exe");
    regular_scheduled_binary(&acct)?;
    verify_scheduled_version(&acct, "acct")?;
    let mut command = Command::new(acct);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = crate::process::spawn_background(&mut command)?;
    let status = child.wait()?;
    child.finish()?;
    Ok(status.code().unwrap_or(1))
}

/// The native trigger launches a short-lived CLI. Serialize delayed runs and
/// re-check the live trigger before doing work in case it changed while asleep.
pub fn wait_for_warmup(
    paths: &Paths,
    accounts: &[String],
    all: bool,
    jitter_mins: u32,
) -> Result<OperationLock, CoreError> {
    use ring::rand::{SecureRandom, SystemRandom};
    if !(1..=1440).contains(&jitter_mins) {
        return Err(invalid(
            "Random warmup delay must be between 1 and 1440 minutes",
        ));
    }
    let lock = OperationLock::at(&resolved_root(&paths.data_dir)?, "warmup-delay.lock")?;
    let current = || -> Result<_, CoreError> {
        let status = warmup_status(paths)?;
        if !status.enabled
            || status.accounts != accounts
            || status.all != all
            || status.jitter_mins != jitter_mins
        {
            return Err(CoreError::blocked(
                "The scheduled warmup was disabled or changed",
            ));
        }
        Ok((status.command, status.interval_mins, status.cron))
    };
    let original = current()?;
    let mut random = [0u8; 4];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| CoreError::Internal("Random delay unavailable".into()))?;
    let seconds = u32::from_le_bytes(random) % (jitter_mins * 60 + 1);
    std::thread::sleep(Duration::from_secs(seconds.into()));
    if original != current()? {
        return Err(CoreError::blocked("The scheduled warmup was replaced"));
    }
    Ok(lock)
}

/// Schedulers run the command from an arbitrary working directory, so a path
/// that is not absolute (a relative `--data-dir`, for example) is resolved here
/// while the invoking shell's directory is still known.
///
/// `has_root` is not enough on Windows: `\AccountSwitcher` has a root but is
/// still drive-relative, so the scheduler would resolve it against its own
/// drive. Only `is_absolute` guarantees the recorded command works later.
fn absolute_path(path: &Path, platform: SchedulePlatform) -> Result<PathBuf, CoreError> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    // The Linux backends are exercised from Windows hosts in tests, where a
    // POSIX path has no Windows root but is already absolute for the target.
    if platform == SchedulePlatform::Linux
        && cfg!(windows)
        && path.to_str().is_some_and(|text| text.starts_with('/'))
    {
        return Ok(path.to_path_buf());
    }
    Ok(std::path::absolute(path)?)
}

/// `schtasks /TR` is parsed with `CommandLineToArgvW` rules.
fn windows_command_line(command: &[String]) -> String {
    command
        .iter()
        .map(|token| windows_quote(token))
        .collect::<Vec<_>>()
        .join(" ")
}

fn windows_quote(token: &str) -> String {
    let trailing = token
        .chars()
        .rev()
        .take_while(|character| *character == '\\')
        .count();
    if !token.is_empty() && !token.contains(char::is_whitespace) && trailing == 0 {
        return token.to_string();
    }
    // Only a run of backslashes directly before the closing quote is special;
    // every such backslash has to be doubled to survive `CommandLineToArgvW`.
    // A literal `"` cannot appear because `validate_token` rejects `"`.
    format!("\"{token}{}\"", "\\".repeat(trailing))
}

/// systemd `ExecStart` quoting: whitespace or a backslash forces quotes, and a
/// backslash inside quotes is escaped as `\\`.
fn systemd_exec_start(command: &[String]) -> String {
    command
        .iter()
        .map(|token| systemd_quote(token))
        .collect::<Vec<_>>()
        .join(" ")
}

fn systemd_quote(token: &str) -> String {
    if !token.is_empty() && !token.contains(char::is_whitespace) && !token.contains('\\') {
        return token.to_string();
    }
    format!("\"{}\"", token.replace('\\', "\\\\"))
}

fn single_quoted_command(command: &[String]) -> String {
    command
        .iter()
        .map(|token| format!("'{token}'"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Split a crontab command line, honoring the single quotes written by
/// [`single_quoted_command`].
fn split_command(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for character in text.chars() {
        match character {
            '"' | '\'' => quoted = !quoted,
            character if character.is_whitespace() && !quoted => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            character => current.push(character),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Split a systemd `ExecStart` value, unescaping `\\` and `\"` inside quotes.
fn split_systemd_command(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        match character {
            '"' => quoted = !quoted,
            '\\' if quoted => match characters.next() {
                Some('\\') => current.push('\\'),
                Some('"') => current.push('"'),
                Some(other) => {
                    current.push('\\');
                    current.push(other);
                }
                None => current.push('\\'),
            },
            character if character.is_whitespace() && !quoted => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            character => current.push(character),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Split a Windows command line written by [`windows_command_line`], where only
/// a run of backslashes directly before a `"` is special.
fn split_windows_command(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut started = false;
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            '\\' if quoted => {
                let mut run = 1;
                while characters.peek() == Some(&'\\') {
                    characters.next();
                    run += 1;
                }
                if characters.peek() == Some(&'"') {
                    characters.next();
                    current.push_str(&"\\".repeat(run / 2));
                    if run % 2 == 1 {
                        current.push('"');
                    } else {
                        quoted = false;
                    }
                } else {
                    current.push_str(&"\\".repeat(run));
                }
                started = true;
            }
            character if character.is_whitespace() && !quoted => {
                if started {
                    tokens.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            character => {
                current.push(character);
                started = true;
            }
        }
    }
    if started {
        tokens.push(current);
    }
    tokens
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ScheduledTargets {
    after_reset: bool,
    jitter_mins: u32,
    all: bool,
    accounts: Vec<String>,
}

fn parse_scheduled_targets(tokens: &[String]) -> ScheduledTargets {
    let mut targets = ScheduledTargets::default();
    let Some(position) = tokens.iter().position(|token| token == "warmup") else {
        return targets;
    };
    if tokens.get(position + 1).map(String::as_str) != Some("codex") {
        return targets;
    }
    let mut args = tokens[position + 2..].iter();
    while let Some(token) = args.next() {
        if token == "--after-reset" {
            targets.after_reset = true;
        } else if token == "--fleet-tick" {
            args.next();
        } else if token == "--jitter-mins" {
            targets.jitter_mins = args.next().and_then(|s| s.parse().ok()).unwrap_or_default();
        } else if token == "--all" {
            targets.all = true;
        } else if token.starts_with('-') {
            break;
        } else if validate_alias(token).is_ok() {
            targets.accounts.push(token.clone());
        }
    }
    targets
}

fn scheduled_data(
    plan: &Plan,
    backend: ScheduleBackend,
    task_name: &str,
    command: &str,
    warning: Option<String>,
) -> ScheduleWarmupData {
    ScheduleWarmupData {
        scheduler_id: None,
        fleet: None,
        enabled: true,
        backend: Some(backend),
        task_name: Some(task_name.to_string()),
        jitter_mins: plan.jitter_mins,
        after_reset: plan.after_reset,
        interval_mins: plan.schedule.interval_mins(),
        cron: plan.schedule.cron_text(),
        all: matches!(plan.targets, Targets::All),
        accounts: match &plan.targets {
            Targets::All => Vec::new(),
            Targets::Accounts(accounts) => accounts.clone(),
        },
        next_run_at: None,
        last_run_at: None,
        command: Some(command.to_string()),
        warning,
    }
}

fn disabled_data(backend: ScheduleBackend, task_name: &str) -> ScheduleWarmupData {
    ScheduleWarmupData {
        enabled: false,
        backend: Some(backend),
        task_name: Some(task_name.to_string()),
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// Windows Task Scheduler
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum WindowsTrigger {
    /// `--interval-mins <N>`: repeats from the installation time.
    Minute {
        step: u32,
    },
    /// `*/N * * * *`: cron anchors the step to midnight, so the task needs an
    /// explicit `00:00` start time to fire on `:00`, `:15`, `:30`, `:45`.
    MinuteAligned {
        step: u32,
    },
    Hourly {
        hours: u32,
        minute: u32,
    },
    Daily {
        hour: u32,
        minute: u32,
    },
    Weekly {
        day: String,
        hour: u32,
        minute: u32,
    },
    Monthly {
        day: u32,
        hour: u32,
        minute: u32,
    },
}

impl WindowsTrigger {
    fn args(&self) -> Vec<String> {
        match self {
            Self::Minute { step } => vec![
                "/SC".into(),
                "MINUTE".into(),
                "/MO".into(),
                step.to_string(),
            ],
            Self::MinuteAligned { step } => vec![
                "/SC".into(),
                "MINUTE".into(),
                "/MO".into(),
                step.to_string(),
                "/ST".into(),
                "00:00".into(),
            ],
            Self::Hourly { hours, minute } => vec![
                "/SC".into(),
                "HOURLY".into(),
                "/MO".into(),
                hours.to_string(),
                "/ST".into(),
                format!("00:{minute:02}"),
            ],
            Self::Daily { hour, minute } => vec![
                "/SC".into(),
                "DAILY".into(),
                "/MO".into(),
                "1".into(),
                "/ST".into(),
                format!("{hour:02}:{minute:02}"),
            ],
            Self::Weekly { day, hour, minute } => vec![
                "/SC".into(),
                "WEEKLY".into(),
                "/MO".into(),
                "1".into(),
                "/D".into(),
                day.clone(),
                "/ST".into(),
                format!("{hour:02}:{minute:02}"),
            ],
            Self::Monthly { day, hour, minute } => vec![
                "/SC".into(),
                "MONTHLY".into(),
                "/MO".into(),
                "1".into(),
                "/D".into(),
                day.to_string(),
                "/ST".into(),
                format!("{hour:02}:{minute:02}"),
            ],
        }
    }
}

fn schtasks_trigger(schedule: &Schedule) -> Result<WindowsTrigger, CoreError> {
    match schedule {
        Schedule::Interval(mins) => windows_interval_trigger(*mins),
        Schedule::Cron(spec) => windows_cron_trigger(spec),
    }
}

/// Cron fields are anchored to midnight, while `/SC MINUTE` and `/SC HOURLY`
/// repeat continuously from the start time, so only cadences that divide an
/// hour or a day fire at the same instants and can be mapped losslessly.
fn windows_cron_trigger(spec: &CronSpec) -> Result<WindowsTrigger, CoreError> {
    let unsupported = || {
        invalid(
            "The Windows Task Scheduler backend supports `*/N * * * *` with N dividing 60, `M */H * * *` with H dividing 24, `M H * * *`, `M H D * *`, and `M H * * DOW` cron patterns",
        )
    };
    match spec.shape() {
        Some(CronShape::EveryMinutes { step: 60 }) => Ok(WindowsTrigger::Hourly {
            hours: 1,
            minute: 0,
        }),
        Some(CronShape::EveryMinutes { step }) if step < 60 && 60u32.is_multiple_of(step) => {
            Ok(WindowsTrigger::MinuteAligned { step })
        }
        Some(CronShape::EveryHours { minute, step: 24 }) => {
            Ok(WindowsTrigger::Daily { hour: 0, minute })
        }
        Some(CronShape::EveryHours { minute, step }) if step < 24 && 24u32.is_multiple_of(step) => {
            Ok(WindowsTrigger::Hourly {
                hours: step,
                minute,
            })
        }
        Some(CronShape::Daily { minute, hour }) => Ok(WindowsTrigger::Daily { hour, minute }),
        Some(CronShape::Weekly {
            minute,
            hour,
            weekday,
        }) => Ok(WindowsTrigger::Weekly {
            day: weekday_name(weekday)
                .ok_or_else(|| invalid("Invalid cron day-of-week field"))?
                .to_ascii_uppercase(),
            hour,
            minute,
        }),
        Some(CronShape::Monthly { minute, hour, day }) => {
            Ok(WindowsTrigger::Monthly { day, hour, minute })
        }
        _ => Err(unsupported()),
    }
}

fn windows_interval_trigger(mins: u32) -> Result<WindowsTrigger, CoreError> {
    if mins == WINDOWS_MAX_INTERVAL_MINS {
        return Ok(WindowsTrigger::Daily { hour: 0, minute: 0 });
    }
    if mins.is_multiple_of(60) && mins / 60 <= 23 {
        return Ok(WindowsTrigger::Hourly {
            hours: mins / 60,
            minute: 0,
        });
    }
    if mins < WINDOWS_MAX_INTERVAL_MINS {
        return Ok(WindowsTrigger::Minute { step: mins });
    }
    Err(invalid(format!(
        "The Windows Task Scheduler backend supports `--interval-mins` up to {WINDOWS_MAX_INTERVAL_MINS} minutes, or multiples of 60 up to 1380 minutes; use `--cron` for longer periods"
    )))
}

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

fn weekday_name(weekday: u32) -> Option<&'static str> {
    WEEKDAYS.get((weekday % 7) as usize).copied()
}

fn weekday_number(name: &str) -> Option<u32> {
    WEEKDAYS
        .iter()
        .position(|day| *day == name)
        .map(|index| index as u32)
}

fn windows_enable(
    runtime: &dyn ScheduleRuntime,
    plan: &Plan,
    command: &str,
) -> Result<ScheduleWarmupData, CoreError> {
    let trigger = schtasks_trigger(&plan.schedule)?;
    let mut args = vec![
        "/Create".to_string(),
        "/TN".into(),
        TASK_NAME.into(),
        "/TR".into(),
        command.into(),
        "/F".into(),
    ];
    args.extend(trigger.args());
    let output = runtime.run("schtasks.exe", &args, None)?;
    if !output.success {
        return Err(CoreError::CommandFailed(
            "Could not create the Windows scheduled task".into(),
        ));
    }
    Ok(scheduled_data(
        plan,
        ScheduleBackend::Schtasks,
        TASK_NAME,
        command,
        None,
    ))
}

fn windows_status(runtime: &dyn ScheduleRuntime) -> Result<ScheduleWarmupData, CoreError> {
    let args = vec![
        "/Query".to_string(),
        "/TN".into(),
        TASK_NAME.into(),
        "/XML".into(),
    ];
    let output = runtime.run("schtasks.exe", &args, None)?;
    if output.success {
        if output.stdout.contains("<Task") {
            return Ok(parse_task_xml(&output.stdout));
        }
        return Err(CoreError::CommandFailed(
            "Could not read the Windows scheduled task".into(),
        ));
    }
    // A failure only means "not scheduled" once the task list proves the task
    // is gone: permission and service errors must not be reported as absent.
    if windows_task_missing(runtime)? {
        return Ok(disabled_data(ScheduleBackend::Schtasks, TASK_NAME));
    }
    Err(CoreError::CommandFailed(
        "Could not query the Windows scheduled task".into(),
    ))
}

fn windows_disable(runtime: &dyn ScheduleRuntime) -> Result<ScheduleWarmupData, CoreError> {
    let args = vec![
        "/Delete".to_string(),
        "/TN".into(),
        TASK_NAME.into(),
        "/F".into(),
    ];
    let output = runtime.run("schtasks.exe", &args, None)?;
    if !output.success && !windows_task_missing(runtime)? {
        return Err(CoreError::CommandFailed(
            "Could not delete the Windows scheduled task".into(),
        ));
    }
    Ok(disabled_data(ScheduleBackend::Schtasks, TASK_NAME))
}

/// Confirm a failed `/Query` or `/Delete` by listing every task as CSV and
/// checking that ours is gone.
///
/// `schtasks` reports a missing task in the host language, so its message is
/// never parsed: the CSV task list is machine-readable and locale-independent.
/// A listing that fails, or that still contains the task, is not a
/// confirmation.
fn windows_task_missing(runtime: &dyn ScheduleRuntime) -> Result<bool, CoreError> {
    let args = vec![
        "/Query".to_string(),
        "/FO".into(),
        "CSV".into(),
        "/NH".into(),
    ];
    let output = runtime.run("schtasks.exe", &args, None)?;
    if !output.success {
        return Err(CoreError::CommandFailed(
            "Could not list the Windows scheduled tasks".into(),
        ));
    }
    Ok(!task_listed(&output.stdout))
}

/// `/Query /FO CSV /NH` starts every row with the quoted task path, so the task
/// name is matched as the whole first field and never as a substring.
fn task_listed(stdout: &str) -> bool {
    let bare = format!("\"{TASK_NAME}\"");
    let rooted = format!("\"\\{TASK_NAME}\"");
    stdout.lines().any(|line| {
        let field = line.split(',').next().unwrap_or_default().trim();
        field.eq_ignore_ascii_case(&bare) || field.eq_ignore_ascii_case(&rooted)
    })
}

fn parse_task_xml(xml: &str) -> ScheduleWarmupData {
    let command = xml_text(xml, "Command").unwrap_or_default();
    // Task XML stores executable and arguments separately. Preserve their token
    // boundary even when the executable path includes spaces without quotes.
    let command = if command.contains(char::is_whitespace) && !command.starts_with('"') {
        windows_quote(&command)
    } else {
        command
    };
    let arguments = xml_text(xml, "Arguments").unwrap_or_default();
    let command = format!("{command} {arguments}").trim().to_string();
    let targets = parse_scheduled_targets(&split_windows_command(&command));
    let (interval_mins, cron) = parse_trigger(xml);
    ScheduleWarmupData {
        scheduler_id: None,
        fleet: None,
        enabled: task_enabled(xml),
        backend: Some(ScheduleBackend::Schtasks),
        task_name: Some(TASK_NAME.to_string()),
        interval_mins,
        cron,
        jitter_mins: targets.jitter_mins,
        after_reset: targets.after_reset,
        all: targets.all,
        accounts: targets.accounts,
        next_run_at: None,
        last_run_at: None,
        command: (!command.is_empty()).then_some(command),
        warning: None,
    }
}

/// `<Settings><Enabled>` is the task-level switch; the `<Enabled>` element of a
/// trigger is a different setting.
fn task_enabled(xml: &str) -> bool {
    xml_block(xml, "Settings")
        .and_then(|settings| xml_text(settings, "Enabled"))
        .is_none_or(|value| !value.eq_ignore_ascii_case("false"))
}

fn parse_trigger(xml: &str) -> (Option<u32>, Option<String>) {
    if let Some(interval) = repetition_interval(xml) {
        // A repetition anchored to midnight repeats on exactly the instants a
        // cron step does, so it reads back as cron; any other start offset only
        // an interval can describe.
        return match repetition_cron(interval, start_time(xml)) {
            Some(cron) => (None, Some(cron)),
            None => (Some(interval), None),
        };
    }
    if let Some(days) = xml_block(xml, "ScheduleByDay")
        .and_then(|block| xml_text(block, "DaysInterval"))
        .and_then(|value| value.parse::<u32>().ok())
    {
        let days = days.max(1);
        // `/SC DAILY /MO 1` fires once a day, so its start time is the whole
        // cadence; report that as cron instead of a coarse 1440-minute interval.
        if days == 1 {
            if let Some((hour, minute)) = start_time(xml) {
                return (None, Some(format!("{minute} {hour} * * *")));
            }
        }
        return (Some(days * WINDOWS_MAX_INTERVAL_MINS), None);
    }
    if let Some(block) = xml_block(xml, "ScheduleByWeek") {
        if let (Some(weekday), Some((hour, minute))) = (xml_weekday(block), start_time(xml)) {
            return (None, Some(format!("{minute} {hour} * * {weekday}")));
        }
    }
    if let Some(day) = xml_block(xml, "ScheduleByMonth")
        .and_then(|block| xml_block(block, "Day"))
        .and_then(parse_cron_number)
    {
        if let Some((hour, minute)) = start_time(xml) {
            return (None, Some(format!("{minute} {hour} {day} * *")));
        }
    }
    (None, None)
}

/// The repetition cadence in minutes, taken from `<Repetition>` or from the
/// legacy `ScheduleByMinute`/`ScheduleByHour` blocks.
fn repetition_interval(xml: &str) -> Option<u32> {
    let interval = |block: &str| xml_text(block, "Interval").and_then(|value| iso_minutes(&value));
    xml_block(xml, "Repetition").and_then(interval).or_else(|| {
        ["ScheduleByHour", "ScheduleByMinute"]
            .iter()
            .find_map(|tag| xml_block(xml, tag).and_then(interval))
    })
}

/// Reverse a midnight-anchored repetition into the cron step that produced it.
fn repetition_cron(interval_mins: u32, boundary: Option<(u32, u32)>) -> Option<String> {
    let (hour, minute) = boundary?;
    if hour != 0 {
        return None;
    }
    if interval_mins < 60 && 60u32.is_multiple_of(interval_mins) {
        if minute != 0 {
            return None;
        }
        return Some(if interval_mins == 1 {
            "* * * * *".to_string()
        } else {
            format!("*/{interval_mins} * * * *")
        });
    }
    if interval_mins.is_multiple_of(60) {
        let hours = interval_mins / 60;
        if hours < 24 && 24u32.is_multiple_of(hours) {
            return Some(if hours == 1 {
                format!("{minute} * * * *")
            } else {
                format!("{minute} */{hours} * * *")
            });
        }
    }
    None
}

/// `PT4H` -> 240, `PT15M` -> 15.
fn iso_minutes(value: &str) -> Option<u32> {
    let rest = value.trim().strip_prefix("PT")?;
    if let Some(hours) = rest.strip_suffix('H') {
        return parse_cron_number(hours).map(|hours| hours * 60);
    }
    rest.strip_suffix('M').and_then(parse_cron_number)
}

fn start_time(xml: &str) -> Option<(u32, u32)> {
    let boundary = xml_text(xml, "StartBoundary")?;
    let time = boundary.split_once('T')?.1;
    let mut parts = time.split(':');
    let hour = parts.next().and_then(parse_cron_number)?;
    let minute = parts.next().and_then(parse_cron_number)?;
    (hour <= 23 && minute <= 59).then_some((hour, minute))
}

fn xml_weekday(block: &str) -> Option<u32> {
    const DAYS: [(&str, u32); 7] = [
        ("Monday", 1),
        ("Tuesday", 2),
        ("Wednesday", 3),
        ("Thursday", 4),
        ("Friday", 5),
        ("Saturday", 6),
        ("Sunday", 0),
    ];
    DAYS.iter()
        .find(|(name, _)| block.contains(&format!("<{name}")))
        .map(|(_, day)| *day)
}

fn xml_block<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(&xml[start..end])
}

fn xml_text(xml: &str, tag: &str) -> Option<String> {
    xml_block(xml, tag).map(|value| value.trim().to_string())
}

// ---------------------------------------------------------------------------
// Linux: systemd user timer, then crontab
// ---------------------------------------------------------------------------

fn linux_status(runtime: &dyn ScheduleRuntime) -> Result<ScheduleWarmupData, CoreError> {
    if let Some(data) = systemd_status(runtime)? {
        return Ok(data);
    }
    crontab_status(runtime)
}

fn linux_enable(
    runtime: &dyn ScheduleRuntime,
    plan: &Plan,
    command: &[String],
) -> Result<ScheduleWarmupData, CoreError> {
    let systemd = systemd_probe(runtime)?;
    let expressible = match &plan.schedule {
        Schedule::Cron(spec) => spec.shape().is_some_and(|shape| shape.systemd_supported()),
        Schedule::Interval(_) => true,
    };
    // The new backend is installed before the previous one is dropped, so a
    // failed install leaves the existing schedule untouched. A failed cleanup
    // rolls the new install back, so the host never keeps both backends.
    if systemd && expressible {
        // Snapshot the unit files first, so a failed install or cleanup restores
        // the timer that was in place instead of leaving a broken one behind.
        let previous = UnitSnapshot::read(runtime)?;
        let rollback =
            |error: CoreError| report_rollback(error, || rollback_units(runtime, &previous));
        let data = match systemd_enable(runtime, plan, command) {
            Ok(data) => data,
            Err(error) => return Err(rollback(error)),
        };
        if let Err(error) = remove_crontab_block(runtime) {
            return Err(rollback(error));
        }
        return Ok(data);
    }
    if crontab_available(runtime)? {
        // Snapshot the previous crontab before the install, so a failed cleanup
        // can put exactly those entries back.
        let previous = crontab_read(runtime)?;
        let data = crontab_enable(runtime, plan, command, previous.as_deref())?;
        if let Err(error) = systemd_remove(runtime) {
            return Err(report_rollback(error, || {
                restore_crontab(runtime, previous.as_deref())
            }));
        }
        return Ok(data);
    }
    Err(invalid(if systemd {
        "This cron pattern is not supported by systemd timers and `crontab` is unavailable"
    } else {
        "No systemd user session or `crontab` is available to schedule the warmup"
    }))
}

fn linux_disable(runtime: &dyn ScheduleRuntime) -> Result<ScheduleWarmupData, CoreError> {
    let had_units = systemd_remove(runtime)?;
    let had_cron = crontab_remove(runtime)?;
    let (backend, task_name) = match (had_units, had_cron) {
        (true, _) => (ScheduleBackend::SystemdUser, SYSTEMD_TIMER),
        (false, true) => (ScheduleBackend::Crontab, TASK_NAME),
        (false, false) if systemd_probe(runtime)? => (ScheduleBackend::SystemdUser, SYSTEMD_TIMER),
        (false, false) => (ScheduleBackend::Crontab, TASK_NAME),
    };
    Ok(disabled_data(backend, task_name))
}

/// Disable and remove the systemd units, reporting whether any were installed.
///
/// The unit files are snapshotted before they are deleted: a failure while the
/// removal is applied puts them back, so a failed cleanup never leaves the user
/// without the timer that was running.
fn systemd_remove(runtime: &dyn ScheduleRuntime) -> Result<bool, CoreError> {
    let dir = systemd_unit_dir(runtime)?;
    let previous = UnitSnapshot::read(runtime)?;
    if previous.is_empty() {
        return Ok(false);
    }
    // The snapshot carries the manager's answer, so a probe that failed while
    // unit files were installed has already aborted this removal: deleting them
    // behind a live manager would leave a timer running that no file describes.
    let systemd = previous.systemd;
    if systemd {
        let output = runtime.run(
            "systemctl",
            &[
                "--user".into(),
                "disable".into(),
                "--now".into(),
                SYSTEMD_TIMER.into(),
            ],
            None,
        )?;
        // A unit the manager never loaded has nothing to disable, but any other
        // failure would leave a live timer behind, so it is reported.
        if !output.success && !systemd_unit_not_loaded(runtime, &output)? {
            return Err(CoreError::CommandFailed(
                "Could not disable the systemd user timer".into(),
            ));
        }
    }
    match delete_units(runtime, &dir, systemd) {
        Ok(()) => Ok(true),
        Err(error) => Err(report_rollback(error, || previous.restore(runtime))),
    }
}

/// Delete the unit files and make the user manager drop them.
fn delete_units(runtime: &dyn ScheduleRuntime, dir: &Path, systemd: bool) -> Result<(), CoreError> {
    runtime.remove_file(&dir.join(SYSTEMD_TIMER))?;
    runtime.remove_file(&dir.join(SYSTEMD_SERVICE))?;
    if systemd {
        let reload = runtime.run(
            "systemctl",
            &["--user".into(), "daemon-reload".into()],
            None,
        )?;
        if !reload.success {
            return Err(CoreError::CommandFailed(
                "Could not reload systemd user units".into(),
            ));
        }
    }
    Ok(())
}

/// The unit files and the timer state as they were before a change, so a failed
/// transition can put the previous timer back instead of leaving the host
/// without one.
struct UnitSnapshot {
    timer: Option<String>,
    service: Option<String>,
    /// Whether a `systemctl --user` manager answered when the snapshot was
    /// taken. Without one there is no state to read and none to restore.
    systemd: bool,
    /// Whether the timer was enabled and active before the change. Both are
    /// restored independently, so a failed update can neither leave a stopped
    /// timer running nor activate a schedule the user had switched off.
    was_enabled: bool,
    was_active: bool,
}

impl UnitSnapshot {
    fn read(runtime: &dyn ScheduleRuntime) -> Result<Self, CoreError> {
        let dir = systemd_unit_dir(runtime)?;
        let timer = runtime.read_file(&dir.join(SYSTEMD_TIMER))?;
        let service = runtime.read_file(&dir.join(SYSTEMD_SERVICE))?;
        // Only an installed timer has a state to record, and a manager that
        // cannot answer is reported rather than assumed absent.
        let systemd = (timer.is_some() || service.is_some()) && systemd_probe(runtime)?;
        Ok(Self {
            was_enabled: systemd && systemctl_state(runtime, "is-enabled", "enabled")?,
            was_active: systemd && systemctl_state(runtime, "is-active", "active")?,
            timer,
            service,
            systemd,
        })
    }

    fn is_empty(&self) -> bool {
        self.timer.is_none() && self.service.is_none()
    }

    /// Put the recorded unit files back, drop the ones the failed change
    /// created, and restore exactly the timer state that was in place before.
    fn restore(&self, runtime: &dyn ScheduleRuntime) -> Result<(), CoreError> {
        let dir = systemd_unit_dir(runtime)?;
        // A snapshot without a timer unit file may still be behind a timer the
        // failed install activated: the manager only accepts a state change for
        // a unit it has loaded, so the timer is switched off while the file the
        // install wrote is still on disk.
        if self.systemd && self.timer.is_none() {
            restore_unit_state(runtime, &["disable"])?;
            restore_unit_state(runtime, &["stop"])?;
        }
        for (path, text) in [
            (dir.join(SYSTEMD_TIMER), self.timer.as_deref()),
            (dir.join(SYSTEMD_SERVICE), self.service.as_deref()),
        ] {
            match text {
                Some(text) => runtime.write_file(&path, text)?,
                None => runtime.remove_file(&path)?,
            }
        }
        if !self.systemd {
            return Ok(());
        }
        let reload = runtime.run(
            "systemctl",
            &["--user".into(), "daemon-reload".into()],
            None,
        )?;
        if !reload.success {
            return Err(CoreError::CommandFailed(
                "Could not reload systemd user units".into(),
            ));
        }
        if self.timer.is_none() {
            return Ok(());
        }
        if self.was_enabled && self.was_active {
            return restore_unit_state(runtime, &["enable", "--now"]);
        }
        // The install that is being undone ran `enable --now`, so a timer that
        // was off before must be switched off again: enablement and activity
        // are restored independently instead of only replaying what was on.
        // A timer that was only enabled keeps its schedule but stays stopped,
        // and one that was only running is started without being enabled, so it
        // is still gone at the next login.
        let enabled = if self.was_enabled {
            "enable"
        } else {
            "disable"
        };
        let active = if self.was_active { "start" } else { "stop" };
        restore_unit_state(runtime, &[enabled])?;
        restore_unit_state(runtime, &[active])
    }
}

/// Apply one `systemctl --user` state verb to the timer, tolerating a unit the
/// manager never loaded: a timer that was off before the change may not be
/// installed either.
fn restore_unit_state(runtime: &dyn ScheduleRuntime, verbs: &[&str]) -> Result<(), CoreError> {
    let mut args = vec!["--user".to_string()];
    args.extend(verbs.iter().map(|verb| verb.to_string()));
    args.push(SYSTEMD_TIMER.into());
    let output = runtime.run("systemctl", &args, None)?;
    if !output.success && !systemd_unit_not_loaded(runtime, &output)? {
        return Err(CoreError::CommandFailed(
            "Could not restore the systemd user timer".into(),
        ));
    }
    Ok(())
}

/// Undo a failed backend install: restore the previous units, or remove the
/// ones the install just created when the host had none.
fn rollback_units(runtime: &dyn ScheduleRuntime, previous: &UnitSnapshot) -> Result<(), CoreError> {
    if previous.is_empty() {
        return systemd_remove(runtime).map(|_| ());
    }
    previous.restore(runtime)
}

/// Report a failed transition together with a failed rollback, so the caller
/// can see that the host may still be in the intermediate state.
fn report_rollback(
    error: CoreError,
    rollback: impl FnOnce() -> Result<(), CoreError>,
) -> CoreError {
    // The closure must not run if a native writer may still be alive.
    if matches!(&error, CoreError::RecoveryRequired(_)) {
        return error;
    }
    match rollback() {
        Ok(()) => error,
        Err(rollback @ CoreError::RecoveryRequired(_)) => {
            CoreError::RecoveryRequired(format!("{error} (rollback unconfirmed: {rollback})"))
        }
        Err(rollback) => CoreError::CommandFailed(format!("{error} (rollback failed: {rollback})")),
    }
}

/// `systemctl disable --now` reports a unit that was never loaded through a
/// localized message, so the state is read from `LoadState`, a machine-readable
/// systemd property, or from systemd's untranslated unit-state tokens.
fn systemd_unit_not_loaded(
    runtime: &dyn ScheduleRuntime,
    failure: &RunOutput,
) -> Result<bool, CoreError> {
    if missing_unit_state(failure) {
        return Ok(true);
    }
    let output = runtime.run(
        "systemctl",
        &[
            "--user".into(),
            "show".into(),
            "--property=LoadState".into(),
            SYSTEMD_TIMER.into(),
        ],
        None,
    )?;
    Ok(missing_unit_state(&output))
}

fn missing_unit_state(output: &RunOutput) -> bool {
    // Unit-state tokens and systemd's `LoadState` property are not localized.
    const MARKERS: [&str; 3] = ["not-found", "not loaded", "no such file"];
    let text = format!("{}\n{}", output.stdout, output.stderr).to_lowercase();
    MARKERS.iter().any(|marker| text.contains(marker))
}

fn remove_crontab_block(runtime: &dyn ScheduleRuntime) -> Result<(), CoreError> {
    if crontab_available(runtime)? {
        crontab_remove(runtime)?;
    }
    Ok(())
}

fn systemd_unit_dir(runtime: &dyn ScheduleRuntime) -> Result<PathBuf, CoreError> {
    let base = match runtime.config_home() {
        Some(dir) => dir,
        None => runtime.home_dir()?.join(".config"),
    };
    Ok(base.join("systemd").join("user"))
}

/// Whether a `systemctl --user` manager can be reached.
///
/// `Ok(false)` means the host has no systemd user manager at all: either the
/// `systemctl` binary is not installed or systemd itself reports that there is
/// no user bus. Every other failure, including a timeout, is reported instead
/// of being read as absent, because the cleanup that follows would then delete
/// unit files the manager still runs.
fn systemd_probe(runtime: &dyn ScheduleRuntime) -> Result<bool, CoreError> {
    let output = match runtime.run(
        "systemctl",
        &["--user".into(), "show-environment".into()],
        None,
    ) {
        Ok(output) => output,
        Err(CoreError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(false)
        }
        Err(error) => return Err(error),
    };
    if output.success {
        return Ok(true);
    }
    if no_user_manager(&output) {
        return Ok(false);
    }
    Err(CoreError::CommandFailed(
        "Could not reach the systemd user manager".into(),
    ))
}

/// Messages systemd prints when no user manager exists at all; unlike most of
/// its diagnostics these are not translated.
///
/// A bus that exists but refuses the connection is not an absent manager: the
/// cleanup that follows would then delete unit files the manager still runs.
fn no_user_manager(output: &RunOutput) -> bool {
    // systemd v256 names the user scope explicitly, while older releases only
    // say "bus"; both spellings carry the reason on the same line.
    const PREFIXES: [&str; 2] = [
        "failed to connect to bus:",
        "failed to connect to user scope bus",
    ];
    // Absence reasons are untranslated; a denied, refused, or otherwise failed
    // connection means the manager may still be running. Only the remainder of
    // the error's own line counts, so a debug line that merely mentions the bus
    // variables cannot turn a real failure into an absent manager.
    const REASONS: [&str; 2] = ["no medium", "no such file"];
    let text = format!("{}\n{}", output.stdout, output.stderr).to_lowercase();
    text.lines().any(|line| {
        if line.contains("not been booted with systemd") {
            return true;
        }
        PREFIXES.iter().any(|prefix| {
            let Some((_, reason)) = line.split_once(prefix) else {
                return false;
            };
            REASONS.iter().any(|marker| reason.contains(marker))
                || (reason.contains("xdg_runtime_dir")
                    && (reason.contains("not set") || reason.contains("not defined")))
        })
    })
}

/// Whether the timer is in the given state, as reported by the user manager.
/// The answer comes from the exit code and the untranslated state token, so a
/// timer that is disabled, inactive, or not installed is never mistaken for a
/// running one.
fn systemctl_state(
    runtime: &dyn ScheduleRuntime,
    verb: &str,
    state: &str,
) -> Result<bool, CoreError> {
    let output = runtime.run(
        "systemctl",
        &["--user".into(), verb.into(), SYSTEMD_TIMER.into()],
        None,
    )?;
    Ok(output.success && output.stdout.trim() == state)
}

fn systemd_enable(
    runtime: &dyn ScheduleRuntime,
    plan: &Plan,
    command: &[String],
) -> Result<ScheduleWarmupData, CoreError> {
    let dir = systemd_unit_dir(runtime)?;
    runtime.write_file(&dir.join(SYSTEMD_SERVICE), &systemd_service_text(command))?;
    runtime.write_file(
        &dir.join(SYSTEMD_TIMER),
        &systemd_timer_text(&plan.schedule)?,
    )?;
    let reload = runtime.run(
        "systemctl",
        &["--user".into(), "daemon-reload".into()],
        None,
    )?;
    if !reload.success {
        return Err(CoreError::CommandFailed(
            "Could not reload systemd user units".into(),
        ));
    }
    let enable = runtime.run(
        "systemctl",
        &[
            "--user".into(),
            "enable".into(),
            "--now".into(),
            SYSTEMD_TIMER.into(),
        ],
        None,
    )?;
    if !enable.success {
        return Err(CoreError::CommandFailed(
            "Could not enable the systemd user timer".into(),
        ));
    }
    let warning = runtime
        .linger_enabled()
        .filter(|enabled| !enabled)
        .map(|_| LINGER_WARNING.to_string());
    Ok(scheduled_data(
        plan,
        ScheduleBackend::SystemdUser,
        SYSTEMD_TIMER,
        &systemd_exec_start(command),
        warning,
    ))
}

fn systemd_service_text(command: &[String]) -> String {
    format!(
        "[Unit]\nDescription=AccountSwitcher scheduled Codex warmup\n\n[Service]\nType=oneshot\nExecStart={}\n",
        systemd_exec_start(command)
    )
}

fn systemd_timer_text(schedule: &Schedule) -> Result<String, CoreError> {
    let trigger = match schedule {
        Schedule::Interval(mins) => format!("OnBootSec=2min\nOnUnitActiveSec={mins}min"),
        Schedule::Cron(spec) => format!("OnCalendar={}", systemd_calendar(spec)?),
    };
    Ok(format!(
        "[Unit]\nDescription=AccountSwitcher scheduled Codex warmup\n\n[Timer]\n{trigger}\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
    ))
}

fn systemd_calendar(spec: &CronSpec) -> Result<String, CoreError> {
    match spec.shape() {
        Some(CronShape::EveryMinutes { step }) => Ok(format!("*-*-* *:0/{step}:00")),
        Some(CronShape::EveryHours { minute, step }) => {
            Ok(format!("*-*-* 0/{step}:{minute:02}:00"))
        }
        Some(CronShape::Daily { minute, hour }) => Ok(format!("*-*-* {hour:02}:{minute:02}:00")),
        Some(CronShape::Weekly {
            minute,
            hour,
            weekday,
        }) => Ok(format!(
            "{} *-*-* {hour:02}:{minute:02}:00",
            weekday_name(weekday).ok_or_else(|| invalid("Invalid cron day-of-week field"))?
        )),
        Some(CronShape::Monthly { .. }) => Err(invalid(
            "The systemd timer backend cannot express a day-of-month cron pattern",
        )),
        None => Err(invalid(
            "The systemd timer backend supports only `*/N * * * *`, `M */H * * *`, `M H * * *`, and `M H * * DOW` cron patterns",
        )),
    }
}

fn systemd_status(runtime: &dyn ScheduleRuntime) -> Result<Option<ScheduleWarmupData>, CoreError> {
    let dir = systemd_unit_dir(runtime)?;
    let timer_text = runtime.read_file(&dir.join(SYSTEMD_TIMER))?;
    let service_text = runtime.read_file(&dir.join(SYSTEMD_SERVICE))?;
    if timer_text.is_none() && service_text.is_none() {
        return Ok(None);
    }
    let timer_text = timer_text.unwrap_or_default();
    let (interval_mins, cron) = parse_timer(&timer_text);
    let command = service_text
        .as_deref()
        .and_then(|text| unit_value(text, "ExecStart"));
    let targets = parse_scheduled_targets(
        &command
            .as_deref()
            .map(split_systemd_command)
            .unwrap_or_default(),
    );
    let enabled = if systemd_probe(runtime)? {
        runtime
            .run(
                "systemctl",
                &["--user".into(), "is-enabled".into(), SYSTEMD_TIMER.into()],
                None,
            )?
            .success
    } else {
        // The unit files are installed; without a user bus the timer state is
        // only knowable once the user session returns.
        true
    };
    let warning = runtime
        .linger_enabled()
        .filter(|enabled| !enabled)
        .map(|_| LINGER_WARNING.to_string());
    Ok(Some(ScheduleWarmupData {
        scheduler_id: None,
        fleet: None,
        enabled,
        backend: Some(ScheduleBackend::SystemdUser),
        task_name: Some(SYSTEMD_TIMER.to_string()),
        interval_mins,
        cron,
        jitter_mins: targets.jitter_mins,
        after_reset: targets.after_reset,
        all: targets.all,
        accounts: targets.accounts,
        next_run_at: None,
        last_run_at: None,
        command,
        warning,
    }))
}

fn parse_timer(text: &str) -> (Option<u32>, Option<String>) {
    if let Some(value) = unit_value(text, "OnUnitActiveSec") {
        let mins = value
            .strip_suffix("min")
            .and_then(parse_cron_number)
            .or_else(|| {
                value
                    .strip_suffix('h')
                    .and_then(parse_cron_number)
                    .map(|h| h * 60)
            });
        if mins.is_some() {
            return (mins, None);
        }
    }
    if let Some(value) = unit_value(text, "OnCalendar") {
        if let Some(cron) = calendar_cron(&value) {
            return (None, Some(cron));
        }
    }
    (None, None)
}

fn unit_value(text: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    text.lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix(&prefix))
        .map(|value| value.trim().to_string())
}

/// Reverse the four supported `OnCalendar=` shapes back into cron.
fn calendar_cron(value: &str) -> Option<String> {
    let parts: Vec<&str> = value.split_whitespace().collect();
    let (weekday, time) = match parts.as_slice() {
        [time] => (None, *time),
        [date, time] if *date == "*-*-*" => (None, *time),
        [weekday, date, time] if *date == "*-*-*" => (Some(*weekday), *time),
        _ => return None,
    };
    let mut fields = time.split(':');
    let hour = fields.next()?;
    let minute = fields.next()?;
    if hour == "*" {
        let step = calendar_step(minute)?;
        return Some(format!("*/{step} * * * *"));
    }
    if let Some(step) = calendar_step(hour) {
        let minute = parse_cron_number(minute)?;
        return Some(format!("{minute} */{step} * * *"));
    }
    let hour = parse_cron_number(hour)?;
    let minute = parse_cron_number(minute)?;
    match weekday {
        Some(weekday) => Some(format!("{minute} {hour} * * {}", weekday_number(weekday)?)),
        None => Some(format!("{minute} {hour} * * *")),
    }
}

fn calendar_step(value: &str) -> Option<u32> {
    value
        .strip_prefix("0/")
        .or_else(|| value.strip_prefix("*/"))
        .and_then(parse_cron_number)
        .filter(|step| *step > 0)
}

// ---------------------------------------------------------------------------
// Linux: crontab fallback
// ---------------------------------------------------------------------------

/// Read the user's crontab.
///
/// `Ok(None)` means there is nothing to preserve: either the user has no
/// crontab yet or `crontab` is not installed at all. Every other failure,
/// including a timeout or a permission error, is reported, so a failed read can
/// never be mistaken for an empty crontab and overwrite the user's entries.
fn crontab_read(runtime: &dyn ScheduleRuntime) -> Result<Option<String>, CoreError> {
    let output = match runtime.run("crontab", &["-l".into()], None) {
        Ok(output) => output,
        // Only a `crontab` that is not installed leaves nothing to preserve.
        Err(CoreError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None)
        }
        Err(error) => return Err(error),
    };
    if output.success {
        // Some implementations exit 0 with empty output when no crontab exists.
        return Ok((!output.stdout.trim().is_empty()).then_some(output.stdout));
    }
    if no_crontab(&output) {
        return Ok(None);
    }
    Err(CoreError::CommandFailed(
        "Could not read the current crontab".into(),
    ))
}

/// `crontab -l` reports a user without a crontab through this message, which is
/// stable across implementations even when it goes to stderr.
fn no_crontab(output: &RunOutput) -> bool {
    format!("{}\n{}", output.stdout, output.stderr)
        .to_lowercase()
        .contains("no crontab for")
}

/// Whether `crontab` is installed. A missing binary is `Ok(false)`; a binary
/// that exists but cannot run is reported instead of being read as absent.
fn crontab_available(runtime: &dyn ScheduleRuntime) -> Result<bool, CoreError> {
    match runtime.run("crontab", &["-l".into()], None) {
        Ok(_) => Ok(true),
        Err(CoreError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn crontab_status(runtime: &dyn ScheduleRuntime) -> Result<ScheduleWarmupData, CoreError> {
    let Some(existing) = crontab_read(runtime)? else {
        return Ok(disabled_data(ScheduleBackend::Crontab, TASK_NAME));
    };
    let Some(line) = crontab_block(&existing)? else {
        return Ok(disabled_data(ScheduleBackend::Crontab, TASK_NAME));
    };
    let (cron, command) = match parse_cron_line(line) {
        Some((cron, command)) => (Some(cron), Some(command)),
        None => (None, Some(line.to_string())),
    };
    let targets =
        parse_scheduled_targets(&command.as_deref().map(split_command).unwrap_or_default());
    Ok(ScheduleWarmupData {
        scheduler_id: None,
        fleet: None,
        enabled: true,
        backend: Some(ScheduleBackend::Crontab),
        task_name: Some(TASK_NAME.to_string()),
        interval_mins: None,
        cron,
        jitter_mins: targets.jitter_mins,
        after_reset: targets.after_reset,
        all: targets.all,
        accounts: targets.accounts,
        next_run_at: None,
        last_run_at: None,
        command,
        warning: None,
    })
}

fn crontab_enable(
    runtime: &dyn ScheduleRuntime,
    plan: &Plan,
    command: &[String],
    existing: Option<&str>,
) -> Result<ScheduleWarmupData, CoreError> {
    let line = cron_line(&plan.schedule, command)?;
    let text = crontab_with_block(existing.unwrap_or_default(), &line)?;
    crontab_write(runtime, &text)?;
    Ok(scheduled_data(
        plan,
        ScheduleBackend::Crontab,
        TASK_NAME,
        &single_quoted_command(command),
        None,
    ))
}

/// Replace the whole crontab through `crontab -`.
fn crontab_write(runtime: &dyn ScheduleRuntime, text: &str) -> Result<(), CoreError> {
    let output = runtime.run("crontab", &["-".into()], Some(text))?;
    if !output.success {
        return Err(CoreError::CommandFailed(
            "Could not update the crontab".into(),
        ));
    }
    Ok(())
}

/// Undo a freshly installed crontab block: put the previous crontab back, or
/// strip the block when the user had no crontab before.
fn restore_crontab(runtime: &dyn ScheduleRuntime, previous: Option<&str>) -> Result<(), CoreError> {
    match previous {
        Some(text) => crontab_write(runtime, text),
        None => crontab_remove(runtime).map(|_| ()),
    }
}

fn crontab_remove(runtime: &dyn ScheduleRuntime) -> Result<bool, CoreError> {
    let Some(existing) = crontab_read(runtime)? else {
        return Ok(false);
    };
    let (text, found) = crontab_without_block(&existing)?;
    if !found {
        return Ok(false);
    }
    crontab_write(runtime, &text)?;
    Ok(true)
}

fn cron_line(schedule: &Schedule, command: &[String]) -> Result<String, CoreError> {
    let cron = match schedule {
        Schedule::Cron(spec) => spec.text.clone(),
        Schedule::Interval(mins) => interval_cron(*mins).ok_or_else(|| {
            invalid(format!(
                "The crontab backend cannot express an interval of {mins} minutes without drift; intervals must evenly divide an hour or a day, and `systemd --user` is required for any other interval"
            ))
        })?,
    };
    Ok(format!(
        "{cron} {} >/dev/null 2>&1",
        single_quoted_command(command)
    ))
}

/// Intervals that map onto a cron schedule that fires at exactly the requested
/// instants. Cron restarts every hour and every day, so a step has to divide 60
/// minutes or 24 hours; other intervals are left to the systemd timer.
fn interval_cron(mins: u32) -> Option<String> {
    if mins < 60 {
        return 60u32.is_multiple_of(mins).then(|| {
            if mins == 1 {
                "* * * * *".to_string()
            } else {
                format!("*/{mins} * * * *")
            }
        });
    }
    let hours = mins / 60;
    if mins.is_multiple_of(60) && hours < 24 && 24u32.is_multiple_of(hours) {
        return Some(if hours == 1 {
            "0 * * * *".to_string()
        } else {
            format!("0 */{hours} * * *")
        });
    }
    match mins {
        1440 => Some("0 0 * * *".to_string()),
        10080 => Some("0 0 * * 0".to_string()),
        _ => None,
    }
}

fn malformed_block() -> CoreError {
    CoreError::InvalidConfig("Malformed AccountSwitcher crontab block".into())
}

/// Locate the single marker block, rejecting a crontab whose markers are
/// unbalanced or duplicated: rewriting it would otherwise discard lines.
fn marker_block(existing: &str) -> Result<Option<(usize, usize)>, CoreError> {
    let mut begin = None;
    let mut end = None;
    for (index, line) in existing.lines().enumerate() {
        let marker = line.trim();
        if marker == CRON_BEGIN {
            if begin.replace(index).is_some() {
                return Err(malformed_block());
            }
        } else if marker == CRON_END && end.replace(index).is_some() {
            return Err(malformed_block());
        }
    }
    match (begin, end) {
        (None, None) => Ok(None),
        (Some(start), Some(stop)) if start < stop => Ok(Some((start, stop))),
        _ => Err(malformed_block()),
    }
}

fn crontab_block(existing: &str) -> Result<Option<&str>, CoreError> {
    let Some((start, stop)) = marker_block(existing)? else {
        return Ok(None);
    };
    let lines: Vec<&str> = existing.lines().collect();
    Ok(lines[start + 1..stop]
        .iter()
        .map(|line| line.trim())
        .find(|line| !line.is_empty() && !line.starts_with('#')))
}

/// Replace (or append) the marker block, leaving the rest of the crontab intact.
fn crontab_with_block(existing: &str, line: &str) -> Result<String, CoreError> {
    let (mut text, _) = crontab_without_block(existing)?;
    text.push_str(CRON_BEGIN);
    text.push('\n');
    text.push_str(line);
    text.push('\n');
    text.push_str(CRON_END);
    text.push('\n');
    Ok(text)
}

/// Strip the marker block; the second value reports whether one was present.
fn crontab_without_block(existing: &str) -> Result<(String, bool), CoreError> {
    let Some((start, stop)) = marker_block(existing)? else {
        return Ok((crontab_text(existing.lines().collect()), false));
    };
    let kept = existing
        .lines()
        .enumerate()
        .filter(|(index, _)| *index < start || *index > stop)
        .map(|(_, line)| line)
        .collect();
    Ok((crontab_text(kept), true))
}

fn crontab_text(lines: Vec<&str>) -> String {
    let mut text = lines.join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    text
}

fn parse_cron_line(line: &str) -> Option<(String, String)> {
    let mut rest = line.trim();
    let mut fields = Vec::with_capacity(5);
    for _ in 0..5 {
        let (field, tail) = rest.split_once(' ')?;
        if field.is_empty() {
            return None;
        }
        fields.push(field);
        rest = tail.trim_start();
    }
    let cron = CronSpec::parse(&fields.join(" ")).ok()?.text;
    (!rest.is_empty()).then(|| (cron, rest.to_string()))
}

// ---------------------------------------------------------------------------
// Real runtime
// ---------------------------------------------------------------------------

struct RealRuntime;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NativeScheduleEffect {
    ReadOnly,
    Mutation,
}

/// Only the fixed read operations used by this module may treat a stopped
/// timed-out client as an ordinary failure. Even a completely stopped write
/// client cannot establish that the native task manager aborted its request.
fn native_schedule_effect(program: &str, args: &[String], has_stdin: bool) -> NativeScheduleEffect {
    let read_only = !has_stdin
        && match program {
            "systemctl" => {
                args.first().is_some_and(|arg| arg == "--user")
                    && args.get(1).is_some_and(|verb| {
                        matches!(
                            verb.as_str(),
                            "show" | "show-environment" | "is-enabled" | "is-active"
                        ) || args
                            == [
                                "--user",
                                "list-jobs",
                                "--no-pager",
                                "--no-legend",
                                "--plain",
                            ]
                    })
            }
            "schtasks.exe" => args
                .first()
                .is_some_and(|arg| arg.eq_ignore_ascii_case("/Query")),
            "crontab" => args == ["-l"],
            _ => false,
        };
    if read_only {
        NativeScheduleEffect::ReadOnly
    } else {
        NativeScheduleEffect::Mutation
    }
}

impl ScheduleRuntime for RealRuntime {
    fn platform(&self) -> SchedulePlatform {
        if cfg!(windows) {
            SchedulePlatform::Windows
        } else {
            SchedulePlatform::Linux
        }
    }

    fn exe_path(&self) -> Result<PathBuf, CoreError> {
        Ok(std::env::current_exe()?)
    }

    fn home_dir(&self) -> Result<PathBuf, CoreError> {
        Ok(crate::paths::os_home()?.canonicalize()?)
    }

    fn config_home(&self) -> Option<PathBuf> {
        // Always use the OS principal's default systemd unit directory. The
        // scope guard rejects a different explicit XDG directory rather than
        // operating on a second set of unit files for the same user manager.
        None
    }

    fn run(
        &self,
        program: &str,
        args: &[String],
        stdin: Option<&str>,
    ) -> Result<RunOutput, CoreError> {
        let mut command = crate::process::command_for(OsStr::new(program));
        command.args(args);
        #[cfg(unix)]
        if program == "systemctl" {
            // The per-UID scheduler is not selected by a caller-supplied bus
            // or shell HOME. Set only this child, never the real user env.
            command
                .env("HOME", self.home_dir()?)
                .env(
                    "XDG_RUNTIME_DIR",
                    format!("/run/user/{}", unsafe { libc::geteuid() }),
                )
                .env_remove("DBUS_SESSION_BUS_ADDRESS")
                .env_remove("XDG_CONFIG_HOME")
                .env_remove("SYSTEMD_UNIT_PATH");
        }
        let effect = native_schedule_effect(program, args, stdin.is_some());
        match stdin {
            Some(input) => self.run_with_stdin(program, command, input, effect),
            None => self.run_captured(program, command, effect),
        }
    }

    fn read_file(&self, path: &Path) -> Result<Option<String>, CoreError> {
        crate::vault::read_bytes(path, true)?
            .map(|bytes| {
                String::from_utf8(bytes)
                    .map_err(|_| CoreError::InvalidConfig("Invalid UTF-8 in scheduler unit".into()))
            })
            .transpose()
    }

    fn write_file(&self, path: &Path, contents: &str) -> Result<(), CoreError> {
        crate::vault::atomic_write_external(path, contents.as_bytes())
    }

    fn remove_file(&self, path: &Path) -> Result<(), CoreError> {
        match crate::vault::remove_file(path) {
            Err(CoreError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    fn linger_enabled(&self) -> Option<bool> {
        #[cfg(unix)]
        {
            crate::agy::linux::linger_enabled()
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    fn lock_dir(&self) -> Result<PathBuf, CoreError> {
        principal_scheduler_root()
    }

    fn legacy_lock_dir(&self) -> Option<PathBuf> {
        #[cfg(windows)]
        let base = std::env::var_os("LOCALAPPDATA")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from);
        #[cfg(unix)]
        let base = std::env::home_dir().map(|home| home.canonicalize().unwrap_or(home));
        base.map(|base| scheduler_root_from_base(&base, self.platform()))
    }

    fn verify_native_scope(&self) -> Result<(), CoreError> {
        if self.platform() == SchedulePlatform::Linux {
            let former_home = std::env::home_dir().map(|home| home.canonicalize().unwrap_or(home));
            let xdg_config = std::env::var_os("XDG_CONFIG_HOME")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from);
            let home = self.home_dir()?;
            verify_linux_config_scope(&home, former_home.as_deref(), xdg_config.as_deref())?;
            verify_linux_manager_scope(self, &home.join(".config/systemd/user"))?;
        }
        Ok(())
    }
}

impl RealRuntime {
    /// Run a command without stdin, capturing stdout and stderr.
    ///
    /// The child is spawned here rather than through
    /// `process::output_with_stderr`, which replaces a failed spawn with a
    /// generic message: callers read the OS error kind to tell an uninstalled
    /// scheduler (`NotFound`) from one that exists but cannot be executed
    /// (`PermissionDenied`).
    fn run_captured(
        &self,
        program: &str,
        command: std::process::Command,
        effect: NativeScheduleEffect,
    ) -> Result<RunOutput, CoreError> {
        self.run_captured_within(program, command, Instant::now() + COMMAND_TIMEOUT, effect)
    }

    /// Capture both pipes under one deadline shared with the child's exit, so a
    /// wrapper that leaves an inherited pipe open cannot outlive it.
    fn run_captured_within(
        &self,
        program: &str,
        mut command: std::process::Command,
        deadline: Instant,
        effect: NativeScheduleEffect,
    ) -> Result<RunOutput, CoreError> {
        use std::process::Stdio;

        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = start_scheduler_child(program, &mut command)?;
        let result = (|| {
            let (sender, receiver) = mpsc::channel();
            spawn_reader(child.stdout.take(), Capture::Stdout, &sender, deadline);
            spawn_reader(child.stderr.take(), Capture::Stderr, &sender, deadline);
            drop(sender);
            let status = wait_for(&mut child, program, deadline)?;
            let captured = collect_capture(&receiver, 2, program, deadline)?;
            child.finish()?;
            if status.success() && !child.positive_completion() {
                return Err(CoreError::CommandFailed(
                    "Native scheduler root exited successfully but complete process-tree success was not confirmed".into()
                ));
            }
            Ok(RunOutput {
                success: status.success(),
                stdout: String::from_utf8_lossy(&captured.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&captured.stderr).into_owned(),
            })
        })();
        settle_scheduler_child(program, &mut child, effect, result)
    }

    fn run_with_stdin(
        &self,
        program: &str,
        command: std::process::Command,
        input: &str,
        effect: NativeScheduleEffect,
    ) -> Result<RunOutput, CoreError> {
        self.run_with_stdin_within(
            program,
            command,
            input,
            Instant::now() + COMMAND_TIMEOUT,
            effect,
        )
    }

    fn run_with_stdin_within(
        &self,
        program: &str,
        mut command: std::process::Command,
        input: &str,
        deadline: Instant,
        effect: NativeScheduleEffect,
    ) -> Result<RunOutput, CoreError> {
        use std::process::Stdio;

        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = start_scheduler_child(program, &mut command)?;
        let result = (|| {
            let mut pipe = child
                .stdin
                .take()
                .ok_or_else(|| CoreError::Internal("Missing command stdin".into()))?;
            let input = input.as_bytes().to_vec();
            let (written, writer_done) = mpsc::channel();
            std::thread::spawn(move || {
                let result = write_scheduler_input(&mut pipe, &input, deadline);
                // Close stdin before the report, so a child waiting for EOF
                // sees it even when the receiver is no longer alive.
                drop(pipe);
                let _ = written.send(result);
            });
            let (sender, receiver) = mpsc::channel();
            spawn_reader(child.stdout.take(), Capture::Stdout, &sender, deadline);
            drop(sender);
            let status = wait_for(&mut child, program, deadline)?;
            match writer_done.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(Ok(())) => {}
                Ok(Err(error)) if error.kind() == std::io::ErrorKind::TimedOut => {
                    return Err(timeout_error(program));
                }
                Ok(Err(error)) => {
                    if status.success() || error.kind() != std::io::ErrorKind::BrokenPipe {
                        return Err(CoreError::Io(error));
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => return Err(timeout_error(program)),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(CoreError::Internal("Command stdin writer panicked".into()));
                }
            }
            let captured = collect_capture(&receiver, 1, program, deadline)?;
            child.finish()?;
            if status.success() && !child.positive_completion() {
                return Err(CoreError::CommandFailed(
                    "Native scheduler root exited successfully but complete process-tree success was not confirmed".into()
                ));
            }
            Ok(RunOutput {
                success: status.success(),
                stdout: String::from_utf8_lossy(&captured.stdout).into_owned(),
                stderr: String::new(),
            })
        })();
        settle_scheduler_child(program, &mut child, effect, result)
    }
}

fn start_scheduler_child(
    program: &str,
    command: &mut std::process::Command,
) -> Result<crate::process::ManagedChild, CoreError> {
    use crate::process::SpawnFailure;
    crate::process::spawn_background_cancellable(command).map_err(|failure| match failure {
        SpawnFailure::NotStarted(error) => start_error(program, error),
        SpawnFailure::Unknown(error) => CoreError::RecoveryRequired(format!(
            "Could not confirm start of {program}: {error}. Inspect the original scheduler locally before retrying"
        )),
    })
}

/// A read-query timeout is an ordinary failed command only after confirmed
/// tree cleanup. For a started write whose result is lost, even successful
/// cleanup is not evidence that the external scheduler withdrew its request.
fn settle_scheduler_child<T>(
    program: &str,
    child: &mut crate::process::ManagedChild,
    effect: NativeScheduleEffect,
    result: Result<T, CoreError>,
) -> Result<T, CoreError> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => match child.stop() {
            Ok(()) if effect == NativeScheduleEffect::Mutation => {
                Err(CoreError::RecoveryRequired(format!(
                    "{error}; the original {program} client tree stopped, but the native scheduler may have changed or still be completing the request. Inspect the original scheduler locally before retrying"
                )))
            }
            Ok(()) => Err(error),
            Err(cleanup) => Err(CoreError::RecoveryRequired(format!(
                "{error}; {program} native process cleanup could not be confirmed ({cleanup}). Inspect the original scheduler locally before retrying"
            ))),
        },
    }
}

/// Keep stdin delivery bounded too: on Unix an abandoned blocking writer
/// must not keep delivering a crontab after the operation's deadline.
fn write_scheduler_input(
    pipe: &mut std::process::ChildStdin,
    input: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    {
        use std::{io, os::fd::AsRawFd};
        let mut input = input;
        let fd = pipe.as_raw_fd();
        // SAFETY: only this parent-owned pipe endpoint is set nonblocking.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        while !input.is_empty() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match pipe.write(input) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(count) => input = &input[count..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(remaining.min(Duration::from_millis(5)));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        // Windows owns the native Job tree and closes its pipes on stop.
        let _ = deadline;
        pipe.write_all(input)
    }
}

/// Keep a spawn failure's OS error kind, so `NotFound` still means "not
/// installed" while a permission error stays a real failure.
fn start_error(program: &str, error: std::io::Error) -> CoreError {
    CoreError::Io(std::io::Error::new(
        error.kind(),
        format!("Could not start {program}: {error}"),
    ))
}

/// Which captured stream a reader thread reports on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Capture {
    Stdout,
    Stderr,
}

/// Captured bytes, keyed by the stream they came from.
#[derive(Debug, Default)]
struct Captured {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Read a captured stream on its own thread, so a full pipe cannot stall the
/// child while it is being waited for, and report the bytes to the collector.
fn spawn_reader(
    pipe: Option<impl std::io::Read + crate::process::Pipe + Send + 'static>,
    stream: Capture,
    sender: &mpsc::Sender<(Capture, std::io::Result<Vec<u8>>)>,
    deadline: Instant,
) {
    let sender = sender.clone();
    std::thread::spawn(move || {
        let result = (|| {
            let mut bytes = Vec::new();
            if let Some(mut pipe) = pipe {
                let mut buf = [0u8; 8192];
                loop {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(std::io::ErrorKind::TimedOut.into());
                    }
                    match crate::process::read_ready(&mut pipe, &mut buf)? {
                        Some(0) => break,
                        Some(n) => {
                            bytes.extend_from_slice(&buf[..n]);
                            if bytes.len() as u64 > MAX_CAPTURED_OUTPUT {
                                break;
                            }
                        }
                        None => std::thread::sleep(remaining.min(Duration::from_millis(5))),
                    }
                }
            }
            Ok(bytes)
        })();
        let _ = sender.send((stream, result));
    });
}

/// Collect every expected stream before `deadline`.
///
/// A reader only finishes at EOF, so a grandchild that inherited the pipe keeps
/// it open long after the child exited; the deadline ends the call there
/// instead of blocking in `join` forever.
fn collect_capture(
    receiver: &mpsc::Receiver<(Capture, std::io::Result<Vec<u8>>)>,
    expected: usize,
    program: &str,
    deadline: Instant,
) -> Result<Captured, CoreError> {
    let mut captured = Captured::default();
    for _ in 0..expected {
        let received = receiver.recv_timeout(deadline.saturating_duration_since(Instant::now()));
        let (stream, bytes) = match received {
            Ok(received) => received,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(timeout_error(program));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(CoreError::Internal("Command output reader panicked".into()))
            }
        };
        let bytes = bytes.map_err(|error| {
            if error.kind() == std::io::ErrorKind::TimedOut {
                timeout_error(program)
            } else {
                CoreError::Io(error)
            }
        })?;
        if bytes.len() as u64 > MAX_CAPTURED_OUTPUT {
            return Err(CoreError::CommandFailed(format!(
                "Command output exceeds {} MiB",
                MAX_CAPTURED_OUTPUT / (1024 * 1024)
            )));
        }
        match stream {
            Capture::Stdout => captured.stdout = bytes,
            Capture::Stderr => captured.stderr = bytes,
        }
    }
    Ok(captured)
}

fn timeout_error(program: &str) -> CoreError {
    CoreError::CommandFailed(format!("{program} timed out"))
}

/// Wait for the original owned child/tree under the shared deadline. The
/// outer caller is responsible for bounded cancellation on every failure.
fn wait_for(
    child: &mut crate::process::ManagedChild,
    program: &str,
    deadline: Instant,
) -> Result<std::process::ExitStatus, CoreError> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timeout_error(program));
        }
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        std::thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

#[cfg(test)]
mod tests;
