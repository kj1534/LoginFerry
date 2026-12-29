//! Linux AGY service and switch integration.

use std::{
    cell::RefCell,
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
    time::Duration,
};

use acct_protocol::{
    AccountProvider, ProcessHealth, RecoverData, ServiceAction, ServiceData, ServiceHealth,
    SessionSummary, SwitchData,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use url::Url;

use crate::{
    journal::home_string,
    paths::Paths,
    redact::redact_text,
    vault::{atomic_write, encode_json, remove_file},
    CoreError,
};

use super::{
    mark_tx_recovery_required, read_tx, remove_tx, save_tx,
    slots::{
        clear_native_pending, native_lease, parse_cli_token, refresh_hash, token_sub,
        unix_layout::{verified_version_layout, Sources, UnixLayout},
        ActiveAgyRecord, AgyCliRunner, AgyIdentity, AgyOAuthTokenFile, AgyStore, AgyVault,
        SharedNativeScope, UserInfoClient,
    },
    AgyTransactionPayload, AgyTxPhase, SwitchOptions,
};

const SERVICE: &str = "antigravity-cli-daemon.service";
#[cfg(target_os = "linux")]
const HUB_SERVICE: &str = "antigravity-cli-hub.service";
#[cfg(target_os = "linux")]
pub(crate) mod hub_alias;
const DB_PATH: &str = "antigravity-cli/conversation_summaries.db";
const UPDATE_TIMEOUT: u64 = 180;

pub type CommandOutput = (i32, String, String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateAbort {
    Interactive,
    Timeout,
}

#[derive(Debug)]
pub struct UpdateOutcome {
    pub exit_code: Option<i32>,
    pub lines: Vec<String>,
    pub abort: Option<UpdateAbort>,
}

/// Private executable evidence for the reviewed switch. The path is the
/// exact resolved executable rather than a later PATH lookup.
#[derive(Clone, PartialEq, Eq)]
pub struct ReviewedExecutable {
    pub path: PathBuf,
    pub digest: [u8; 32],
    pub device: u64,
    pub inode: u64,
}

fn reviewed_changed() -> CoreError {
    CoreError::blocked("The reviewed AGY execution context changed; inspect and confirm again")
}

pub trait LinuxRuntime {
    fn run_command(
        &self,
        program: &Path,
        args: &[&str],
        env_overrides: &[(&str, Option<&str>)],
        timeout_secs: u64,
    ) -> Result<CommandOutput, CoreError>;
    fn run_update(&self, binary: &Path, timeout_secs: u64) -> Result<UpdateOutcome, CoreError>;
    fn agy_path(&self) -> Result<PathBuf, CoreError>;
    fn list_proc_entries(&self) -> Result<Vec<ProcProcess>, CoreError>;
    fn signal_process(&self, pid: u32, force: bool) -> Result<(), CoreError>;
    // Only B2 calls these stricter methods. A legacy/test runtime without
    // reviewed evidence cannot silently fall back to unchecked enumeration.
    fn reviewed_executable(&self) -> Result<ReviewedExecutable, CoreError> {
        Err(reviewed_changed())
    }
    fn reviewed_proc_entries(
        &self,
        _image: &ReviewedExecutable,
    ) -> Result<Vec<ProcProcess>, CoreError> {
        Err(reviewed_changed())
    }
    fn signal_confirmed(
        &self,
        _process: &ProcProcess,
        _force: bool,
        _image: &ReviewedExecutable,
    ) -> Result<(), CoreError> {
        Err(reviewed_changed())
    }
    fn sleep(&self, duration: Duration);
    fn now_millis(&self) -> u64;
    /// Presence only; the application never inspects ADC credentials or values.
    fn adc_mode_present(&self) -> bool {
        false
    }
}

struct ReviewedRuntime<'a> {
    inner: &'a dyn LinuxRuntime,
    executable: ReviewedExecutable,
    version: RefCell<Option<String>>,
}
impl ReviewedRuntime<'_> {
    fn require_image(&self) -> Result<(), CoreError> {
        if self.inner.reviewed_executable()? != self.executable {
            return Err(reviewed_changed());
        }
        Ok(())
    }
}
impl LinuxRuntime for ReviewedRuntime<'_> {
    fn run_command(
        &self,
        program: &Path,
        args: &[&str],
        env: &[(&str, Option<&str>)],
        timeout: u64,
    ) -> Result<CommandOutput, CoreError> {
        let provider = program == self.executable.path;
        if provider {
            self.require_image()?;
        }
        let result = self.inner.run_command(program, args, env, timeout);
        if provider {
            self.require_image()?;
            if let Ok((0, stdout, _)) = &result {
                if args == ["--version"] {
                    let version = stdout.trim();
                    let mut prior = self.version.borrow_mut();
                    if prior.as_deref().is_some_and(|old| old != version) {
                        return Err(reviewed_changed());
                    }
                    *prior = Some(version.to_owned());
                }
            }
        }
        result
    }
    fn run_update(&self, _: &Path, _: u64) -> Result<UpdateOutcome, CoreError> {
        Err(reviewed_changed())
    }
    fn agy_path(&self) -> Result<PathBuf, CoreError> {
        self.require_image()?;
        Ok(self.executable.path.clone())
    }
    fn list_proc_entries(&self) -> Result<Vec<ProcProcess>, CoreError> {
        self.require_image()?;
        let result = self.inner.reviewed_proc_entries(&self.executable);
        self.require_image()?;
        result
    }
    fn signal_process(&self, _: u32, _: bool) -> Result<(), CoreError> {
        Err(reviewed_changed())
    }
    fn signal_confirmed(
        &self,
        process: &ProcProcess,
        force: bool,
        image: &ReviewedExecutable,
    ) -> Result<(), CoreError> {
        if image != &self.executable {
            return Err(reviewed_changed());
        }
        self.require_image()?;
        self.inner.signal_confirmed(process, force, image)
    }
    fn sleep(&self, duration: Duration) {
        self.inner.sleep(duration);
    }
    fn now_millis(&self) -> u64 {
        self.inner.now_millis()
    }
    fn adc_mode_present(&self) -> bool {
        self.inner.adc_mode_present()
    }
}

struct ReviewedRunner<'a, 'b> {
    inner: &'a dyn AgyCliRunner,
    runtime: &'a ReviewedRuntime<'b>,
}
impl AgyCliRunner for ReviewedRunner<'_, '_> {
    fn refresh(&self, dir: &Path) -> Result<(), CoreError> {
        self.runtime.require_image()?;
        let result = self.inner.refresh(dir);
        self.runtime.require_image()?;
        result
    }
    fn unix_layout(&self, paths: &Paths) -> Result<UnixLayout, CoreError> {
        self.runtime.require_image()?;
        let result = self.inner.unix_layout(paths);
        self.runtime.require_image()?;
        result
    }
    fn unix_refresh_layout(&self, paths: &Paths) -> Result<(UnixLayout, bool), CoreError> {
        self.runtime.require_image()?;
        let result = self.inner.unix_refresh_layout(paths);
        self.runtime.require_image()?;
        result
    }
    #[cfg(all(windows, test))]
    fn simulate_unix_layout(&self) -> bool {
        self.inner.simulate_unix_layout()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcProcess {
    pub pid: u32,
    pub start_time: u64,
    pub daemon: bool,
    pub cwd: PathBuf,
    pub conversation_id: Option<String>,
    pub conversation_title: Option<String>,
}

pub fn scan_proc_dir(
    proc_root: &Path,
    expected_uid: Option<u32>,
    agy_names: &[String],
    daemon_pid: u32,
) -> Result<Vec<ProcProcess>, CoreError> {
    let mut processes = Vec::new();
    for entry in fs::read_dir(proc_root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .filter(|name| name.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|name| name.parse::<u32>().ok())
            .filter(|&pid| pid != 0)
        else {
            continue;
        };
        let path = entry.path();
        if owned_by(&path, expected_uid) {
            if let Some(process) = read_process(&path, pid, agy_names, daemon_pid) {
                processes.push(process);
            }
        }
    }
    processes.sort_unstable_by_key(|process| process.pid);
    Ok(processes)
}

fn owned_by(path: &Path, expected_uid: Option<u32>) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        expected_uid.is_none_or(|uid| fs::metadata(path).is_ok_and(|meta| meta.uid() == uid))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        expected_uid.is_none()
    }
}

fn process_start_time(path: &Path) -> Option<u64> {
    let stat = fs::read_to_string(path.join("stat")).ok()?;
    let (_, fields) = stat.rsplit_once(')')?;
    let mut fields = fields.split_whitespace();
    if fields.next()? == "Z" {
        return None;
    }
    fields.nth(18)?.parse().ok()
}

fn read_process(
    path: &Path,
    pid: u32,
    agy_names: &[String],
    daemon_pid: u32,
) -> Option<ProcProcess> {
    let start_time = process_start_time(path)?;
    let cgroup = fs::read_to_string(path.join("cgroup")).ok()?;
    let daemon = pid == daemon_pid
        || cgroup
            .lines()
            .filter_map(|line| line.splitn(3, ':').nth(2))
            .any(|group| group.split('/').any(|part| part == SERVICE));
    let mut process = ProcProcess {
        pid,
        start_time,
        daemon,
        cwd: PathBuf::new(),
        conversation_id: None,
        conversation_title: None,
    };
    if !daemon {
        let cmdline = fs::read(path.join("cmdline")).ok()?;
        let cmdline = String::from_utf8_lossy(&cmdline);
        let mut argv = cmdline.trim_end_matches('\0').split('\0');
        let argv0 = argv.next().filter(|arg| !arg.is_empty())?;
        let comm = fs::read_to_string(path.join("comm")).ok()?;
        let exe = fs::read_link(path.join("exe")).unwrap_or_default();
        let exe = exe.file_name().and_then(|name| name.to_str()).unwrap_or("");
        let names = [
            argv0.rsplit('/').next().unwrap_or_default(),
            comm.trim(),
            exe.trim_end_matches(" (deleted)"),
        ];
        if names.iter().any(|name| {
            ["python", "backend.py", "agy-account-manager"]
                .iter()
                .any(|prefix| name.starts_with(prefix))
        }) || !names
            .iter()
            .any(|&name| name == "agy" || agy_names.iter().any(|alias| alias == name))
        {
            return None;
        }
        let mut argv = argv.peekable();
        while let Some(arg) = argv.next() {
            // A foreground Remote Control server can run outside the user
            // service cgroup. Treat it as a daemon too, never as an external
            // conversation that a forced GCP switch is allowed to interrupt.
            if arg == "remote-control" && matches!(argv.peek().copied(), Some("serve" | "start")) {
                process.daemon = true;
            }
            let conversation = if arg == "--conversation" {
                argv.peek().copied()
            } else {
                arg.strip_prefix("--conversation=")
            };
            if let Some(id) = conversation {
                process.conversation_id = (!id.is_empty()).then(|| id.to_owned());
            }
        }
        process.cwd = fs::read_link(path.join("cwd")).unwrap_or_default();
    }
    // The PID directory could have been replaced while reading its files.
    (process_start_time(path) == Some(start_time)).then_some(process)
}

// C2 status must distinguish an observed idle provider from an incomplete
// inventory. Keep the legacy scanner's permissive behavior for its existing
// callers; this path does not invoke AGY or inspect credentials.
fn process_stat_checked(path: &Path) -> io::Result<Option<(u64, bool)>> {
    let malformed = || io::Error::new(io::ErrorKind::InvalidData, "Unverified process stat");
    let stat = fs::read_to_string(path.join("stat"))?;
    let (_, fields) = stat.rsplit_once(')').ok_or_else(malformed)?;
    let mut fields = fields.split_whitespace();
    let state = fields.next().ok_or_else(malformed)?;
    if matches!(state, "Z" | "X" | "x") {
        return Ok(None);
    }
    if !matches!(state, "R" | "S" | "D" | "T" | "t" | "W" | "P" | "I" | "K") {
        return Err(malformed());
    }
    let flags: u64 = fields
        .nth(5)
        .and_then(|v| v.parse().ok())
        .ok_or_else(malformed)?;
    let start: u64 = fields
        .nth(12)
        .and_then(|v| v.parse().ok())
        .ok_or_else(malformed)?;
    // PF_KTHREAD: a kernel thread has no userspace executable or arguments.
    Ok(Some((start, flags & 0x0020_0000 != 0)))
}

fn no_longer_live(path: &Path) -> bool {
    matches!(fs::metadata(path), Err(e) if e.kind() == io::ErrorKind::NotFound)
        || matches!(process_stat_checked(path), Ok(None))
}

fn effective_uid(path: &Path) -> io::Result<u32> {
    // Non-dumpable process directories may be owned by root even though the
    // effective UID is our user. /proc/status identifies that actual UID.
    let status = fs::read(path.join("status"))?;
    String::from_utf8_lossy(&status)
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|uids| uids.split_whitespace().nth(1))
        .and_then(|uid| uid.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Unverified process UID"))
}

fn definitely_other_owner(path: &Path, uid: u32) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // A root owner is not proof of another effective UID.
        fs::metadata(path).is_ok_and(|m| m.uid() != 0 && m.uid() != uid)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, uid);
        false
    }
}

fn read_process_checked(
    path: &Path,
    pid: u32,
    names: &[String],
    daemon_pid: u32,
) -> io::Result<Option<ProcProcess>> {
    let Some((start_time, kernel_thread)) = process_stat_checked(path)? else {
        return Ok(None);
    };
    // PID replacement during even a negative classification is not idle evidence.
    let finish = |observation| match process_stat_checked(path)? {
        Some((last, _)) if last == start_time => Ok(observation),
        None => Ok(None),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Process changed during inventory",
        )),
    };
    let cgroup = fs::read_to_string(path.join("cgroup"))?;
    if cgroup.lines().any(|line| {
        !line.is_empty()
            && line
                .splitn(3, ':')
                .nth(2)
                .is_none_or(|group| !group.starts_with('/'))
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unverified process cgroup",
        ));
    }
    let daemon = pid == daemon_pid
        || cgroup
            .lines()
            .filter_map(|line| line.splitn(3, ':').nth(2))
            .any(|group| group.split('/').any(|part| part == SERVICE));
    let mut process = ProcProcess {
        pid,
        start_time,
        daemon,
        cwd: PathBuf::new(),
        conversation_id: None,
        conversation_title: None,
    };
    if !daemon {
        if kernel_thread {
            return finish(None);
        }
        let cmdline = fs::read(path.join("cmdline"))?;
        let cmdline = String::from_utf8_lossy(&cmdline);
        let mut args = cmdline.trim_end_matches('\0').split('\0');
        let argv0 = args.next().filter(|arg| !arg.is_empty()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Live process arguments unavailable",
            )
        })?;
        let comm = fs::read_to_string(path.join("comm"))?;
        let exe = fs::read_link(path.join("exe"));
        let argv_name = argv0.rsplit('/').next().unwrap_or_default();
        let comm_name = comm.trim();
        let exe_name = exe
            .as_ref()
            .ok()
            .and_then(|e| e.file_name())
            .and_then(|name| name.to_str())
            .unwrap_or("")
            .trim_end_matches(" (deleted)");
        let observed = [argv_name, comm_name, exe_name];
        let agy_name = observed
            .iter()
            .any(|&name| name == "agy" || names.iter().any(|alias| alias == name));
        let excluded_manager = observed.iter().any(|name| {
            ["python", "backend.py", "agy-account-manager"]
                .iter()
                .any(|prefix| name.starts_with(prefix))
        });
        if excluded_manager {
            if agy_name {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Conflicting AGY process classification",
                ));
            }
            return finish(None);
        }
        if !agy_name {
            // The executable image may be the only AGY alias evidence.
            // Do not certify that an uninspectable live image is unrelated.
            exe?;
            return finish(None);
        }
        let mut args = args.peekable();
        while let Some(arg) = args.next() {
            if arg == "remote-control" && matches!(args.peek().copied(), Some("serve" | "start")) {
                process.daemon = true;
            }
            let conversation = if arg == "--conversation" {
                args.peek().copied()
            } else {
                arg.strip_prefix("--conversation=")
            };
            if let Some(id) = conversation {
                process.conversation_id = (!id.is_empty()).then(|| id.to_owned());
            }
        }
    }
    process.cwd = fs::read_link(path.join("cwd")).unwrap_or_default();
    finish(Some(process))
}

#[cfg(unix)]
fn exact_reviewed_image(path: &Path, image: &ReviewedExecutable) -> Result<bool, CoreError> {
    use std::os::unix::fs::MetadataExt;
    let executable = path.join("exe");
    let linked = fs::read_link(&executable)?;
    let name = linked.as_os_str().as_encoded_bytes();
    if name.ends_with(b" (deleted)") {
        return Ok(false);
    }
    let meta = fs::metadata(&executable)?;
    Ok(meta.is_file() && meta.dev() == image.device && meta.ino() == image.inode)
}

#[cfg(unix)]
fn require_reviewed_external_images(
    proc_root: &Path,
    processes: &[ProcProcess],
    image: &ReviewedExecutable,
) -> Result<(), CoreError> {
    for process in processes.iter().filter(|p| !p.daemon) {
        let path = proc_root.join(process.pid.to_string());
        if !exact_reviewed_image(&path, image).unwrap_or(false) {
            // An ambiguous matching name is not authorized for termination.
            return Err(CoreError::blocked("A named AGY process is not the exact reviewed executable image; close or inspect it manually"));
        }
        if process_stat_checked(&path)?.map(|(start, _)| start) != Some(process.start_time) {
            return Err(reviewed_changed());
        }
    }
    Ok(())
}
fn observe_proc_checked(
    path: &Path,
    pid: u32,
    uid: u32,
    names: &[String],
    daemon_pid: u32,
) -> Result<Option<ProcProcess>, CoreError> {
    match effective_uid(path) {
        Ok(actual) if actual != uid => return Ok(None),
        Ok(_) => (),
        Err(_) if no_longer_live(path) || definitely_other_owner(path, uid) => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    match read_process_checked(path, pid, names, daemon_pid) {
        Ok(process) => Ok(process),
        Err(_) if no_longer_live(path) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn scan_proc_dir_checked(
    proc_root: &Path,
    uid: u32,
    names: &[String],
    daemon_pid: u32,
) -> Result<Vec<ProcProcess>, CoreError> {
    let mut processes = Vec::new();
    for entry in fs::read_dir(proc_root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .filter(|name| name.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|name| name.parse::<u32>().ok())
            .filter(|pid| *pid != 0)
        else {
            continue;
        };
        let path = entry.path();
        if let Some(process) = observe_proc_checked(&path, pid, uid, names, daemon_pid)? {
            processes.push(process);
        }
    }
    processes.sort_unstable_by_key(|process| process.pid);
    Ok(processes)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ServiceState {
    configured: Option<bool>,
    bus_reachable: bool,
    load_state: String,
    active_state: String,
    sub_state: String,
    main_pid: u32,
}

impl ServiceState {
    fn unknown() -> Self {
        Self {
            configured: None,
            bus_reachable: false,
            load_state: "unknown".into(),
            active_state: "unknown".into(),
            sub_state: "unknown".into(),
            main_pid: 0,
        }
    }

    fn not_configured(bus_reachable: bool, load_state: &str) -> Self {
        Self {
            configured: Some(false),
            bus_reachable,
            load_state: load_state.into(),
            active_state: "not-configured".into(),
            sub_state: "none".into(),
            main_pid: 0,
        }
    }

    fn transitioning(&self) -> bool {
        matches!(
            self.active_state.as_str(),
            "activating" | "deactivating" | "reloading"
        )
    }

    fn running(&self) -> bool {
        self.active_state == "active" || self.transitioning()
    }

    fn health(&self) -> ServiceHealth {
        ServiceHealth {
            name: SERVICE.into(),
            running: self.running(),
        }
    }

    fn is_daemon(&self, process: &ProcProcess) -> bool {
        process.daemon || process.pid == self.main_pid
    }
}

fn service_state(runtime: &dyn LinuxRuntime) -> ServiceState {
    service_state_for(runtime, SERVICE)
}
fn service_state_for(runtime: &dyn LinuxRuntime, unit: &str) -> ServiceState {
    let (code, stdout, stderr) = match runtime.run_command(
        Path::new("systemctl"),
        &[
            "--user",
            "show",
            unit,
            "--property=ActiveState,SubState,MainPID,LoadState",
        ],
        &[],
        8,
    ) {
        Ok(output) => output,
        Err(CoreError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            return ServiceState::not_configured(false, "");
        }
        Err(_) => return ServiceState::unknown(),
    };
    let fields: std::collections::HashMap<_, _> = stdout
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();
    let field = |name| fields.get(name).copied().unwrap_or_default();
    let load = field("LoadState");
    let active = field("ActiveState");
    if load == "not-found"
        || load.is_empty()
            && (code == 0
                || ["could not be found", "not loaded", "not found"]
                    .iter()
                    .any(|phrase| stderr.to_ascii_lowercase().contains(phrase)))
    {
        return ServiceState::not_configured(true, load);
    }
    if load.is_empty() || (load != "masked" && code != 0 && active.is_empty()) {
        return ServiceState::unknown();
    }
    let state_field = |name| match field(name) {
        "" => "unknown".into(),
        value => value.to_owned(),
    };
    ServiceState {
        configured: Some(load != "masked"),
        bus_reachable: true,
        load_state: load.into(),
        active_state: state_field("ActiveState"),
        sub_state: state_field("SubState"),
        main_pid: field("MainPID").parse().unwrap_or(0),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityState {
    NoActiveInstances,
    Idle,
    Busy,
    Unknown,
}

struct Activity {
    state: ActivityState,
    daemon_running: bool,
    external: Vec<ProcProcess>,
    daemon: Vec<ProcProcess>,
    generation: Option<[u8; 32]>,
}

fn activity(paths: &Paths, runtime: &dyn LinuxRuntime, service: &ServiceState) -> Activity {
    activity_with_generation(paths, runtime, service, false)
}

fn activity_with_generation(
    paths: &Paths,
    runtime: &dyn LinuxRuntime,
    service: &ServiceState,
    reviewed: bool,
) -> Activity {
    let mut result = Activity {
        state: ActivityState::Unknown,
        daemon_running: service.running() || service.main_pid != 0,
        external: Vec::new(),
        daemon: Vec::new(),
        generation: None,
    };
    let Ok(processes) = runtime.list_proc_entries() else {
        return result;
    };
    for process in processes {
        if service.is_daemon(&process) {
            result.daemon_running = true;
            result.daemon.push(process);
        } else {
            result.external.push(process);
        }
    }
    if service.active_state == "unknown" {
        return result;
    }
    if !result.daemon_running && result.external.is_empty() {
        result.state = ActivityState::NoActiveInstances;
    } else if let Some((state, generation)) = read_activity(
        &paths.gemini_dir().join(DB_PATH),
        &mut result.external,
        reviewed,
    ) {
        result.state = state;
        result.generation = generation;
    }
    result
}

#[derive(Clone, PartialEq, Eq, Serialize)]
struct ReviewedActivity {
    service: ServiceState,
    state: ActivityState,
    daemon: Vec<(u32, u64)>,
    external: Vec<(u32, u64)>,
    generation: Option<[u8; 32]>,
}
fn reviewed_activity(
    paths: &Paths,
    runtime: &dyn LinuxRuntime,
    service: &ServiceState,
    force: bool,
) -> Result<(ReviewedActivity, Activity), CoreError> {
    let activity = activity_with_generation(paths, runtime, service, true);
    if service.load_state == "masked" || service.transitioning()
        || activity.state == ActivityState::Unknown
        || (!force && (activity.state == ActivityState::Busy || !activity.external.is_empty()))
        // A foreground/unknown daemon is not the managed systemd service.
        // Even an explicit external-force choice never authorizes a busy daemon.
        || (activity.daemon_running && (activity.state != ActivityState::Idle
            || service.active_state != "active" || service.main_pid == 0
            || !activity.daemon.iter().any(|p|p.pid == service.main_pid)))
    {
        return Err(CoreError::blocked("The reviewed AGY processes or daemon could not be confirmed idle within the authorized scope"));
    }
    let identities = |processes: &[ProcProcess]| {
        let mut result: Vec<_> = processes.iter().map(|p| (p.pid, p.start_time)).collect();
        result.sort_unstable();
        result
    };
    let frozen = ReviewedActivity {
        service: service.clone(),
        state: activity.state,
        daemon: identities(&activity.daemon),
        external: identities(&activity.external),
        generation: activity.generation,
    };
    Ok((frozen, activity))
}
impl ReviewedActivity {
    fn require_same(
        &self,
        paths: &Paths,
        runtime: &dyn LinuxRuntime,
        force: bool,
        allow_exited: bool,
    ) -> Result<(), CoreError> {
        let service = service_state(runtime);
        let (now, _) = reviewed_activity(paths, runtime, &service, force)?;
        if &now == self {
            return Ok(());
        }
        // A previously approved process may have exited; no additional
        // process, state change, or changed turn may be added to its scope.
        if allow_exited
            && now.service == self.service
            && now.daemon == self.daemon
            && now.external.iter().all(|id| self.external.contains(id))
            && ((now.state == self.state && now.generation == self.generation)
                || (now.external.is_empty()
                    && now.daemon.is_empty()
                    && now.state == ActivityState::NoActiveInstances))
        {
            return Ok(());
        }
        Err(reviewed_changed())
    }
}

fn read_activity(
    path: &Path,
    external: &mut [ProcProcess],
    reviewed: bool,
) -> Option<(ActivityState, Option<[u8; 32]>)> {
    let mut header = Vec::with_capacity(20);
    File::open(path)
        .ok()?
        .take(20)
        .read_to_end(&mut header)
        .ok()?;
    if header.len() == 20
        && (header[18] == 2 || header[19] == 2)
        && ["-wal", "-shm"].iter().any(|suffix| {
            let mut sidecar = path.as_os_str().to_owned();
            sidecar.push(suffix);
            !Path::new(&sidecar).is_file()
        })
    {
        return None;
    }
    // The snapshot keeps the private copy alive next to the read-only connection.
    let (_snapshot, db) = crate::sqlite_readonly::open_consistent_readonly_snapshot(path)?;
    let mut schema = db
        .prepare("PRAGMA table_info(conversation_summaries)")
        .ok()?;
    let columns = schema
        .query_map([], |row| row.get::<_, String>(1))
        .ok()?
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    if [
        "conversation_id",
        "workspace_uris",
        "status",
        "not_fully_idle",
        "last_modified_time",
    ]
    .iter()
    .any(|name| !columns.iter().any(|column| column == name))
    {
        return None;
    }
    let title = match (
        columns.iter().any(|column| column == "title"),
        columns.iter().any(|column| column == "summary"),
    ) {
        (true, true) => "COALESCE(NULLIF(title, ''), NULLIF(summary, ''))",
        (true, false) => "NULLIF(title, '')",
        (false, true) => "NULLIF(summary, '')",
        (false, false) => "NULL",
    };
    let mut query = db
        .prepare(&format!(
            "SELECT conversation_id, workspace_uris, {title},
                    COALESCE(not_fully_idle != 0, 0)
                    OR COALESCE(status, '') NOT IN ('', 'CASCADE_RUN_STATUS_IDLE')
             FROM conversation_summaries ORDER BY last_modified_time DESC",
        ))
        .ok()?;
    let rows = query
        .query_map([], |row| {
            Ok((
                row.get::<_, Option<String>>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, bool>(3)?,
            ))
        })
        .ok()?
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    for process in external {
        let matching_row = if let Some(id) = &process.conversation_id {
            rows.iter()
                .find(|(candidate, ..)| candidate.as_ref() == Some(id))
        } else {
            let mut matches = rows.iter().filter(|(_, workspace, ..)| {
                workspace
                    .as_deref()
                    .is_some_and(|workspace| workspace_matches(workspace, &process.cwd))
            });
            matches.next().filter(|_| matches.next().is_none())
        };
        if let Some((Some(id), _, title, _)) =
            matching_row.filter(|row| row.0.as_ref().is_some_and(|id| !id.is_empty()))
        {
            process.conversation_id = Some(id.clone());
            process.conversation_title = title
                .as_deref()
                .map(|title| redact_text(title, &[]).chars().take(240).collect());
        }
    }
    let generation = if reviewed {
        // Exact turn metadata from the same immutable SQLite snapshot as the
        // aggregate. No titles or conversation content enter public receipts.
        let mut query = db
            .prepare(
                "SELECT conversation_id,status,not_fully_idle,last_modified_time
            FROM conversation_summaries
            ORDER BY conversation_id,status,not_fully_idle,last_modified_time",
            )
            .ok()?;
        let turns = query
            .query_map([], |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                ))
            })
            .ok()?
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        Some(Sha256::digest(serde_json::to_vec(&turns).ok()?).into())
    } else {
        None
    };
    Some((
        if rows.iter().any(|(_, _, _, busy)| *busy) {
            ActivityState::Busy
        } else {
            ActivityState::Idle
        },
        generation,
    ))
}

fn agy_version(runtime: &dyn LinuxRuntime, binary: &Path) -> Option<String> {
    let (code, stdout, _) = runtime.run_command(binary, &["--version"], &[], 5).ok()?;
    let version = stdout.trim();
    (code == 0 && !version.is_empty())
        .then(|| redact_text(version, &[]).chars().take(120).collect())
}

fn journal_lines(runtime: &dyn LinuxRuntime, lines: usize) -> Result<Vec<String>, CoreError> {
    journal_lines_for(runtime, lines, SERVICE)
}
fn journal_lines_for(
    runtime: &dyn LinuxRuntime,
    lines: usize,
    unit: &str,
) -> Result<Vec<String>, CoreError> {
    let lines = lines.clamp(1, 1000).to_string();
    let (code, stdout, stderr) = runtime.run_command(
        Path::new("journalctl"),
        &[
            "--user",
            "-u",
            unit,
            "-n",
            &lines,
            "--no-pager",
            "--output=short-iso",
        ],
        &[],
        15,
    )?;
    if code != 0 {
        return Err(command_error(
            "Could not read AGY service logs",
            stderr.lines(),
            3,
        ));
    }
    Ok(stdout.lines().map(|line| redact_text(line, &[])).collect())
}

fn command_error<'a>(
    message: &str,
    lines: impl DoubleEndedIterator<Item = &'a str>,
    limit: usize,
) -> CoreError {
    let mut tail: Vec<_> = lines
        .rev()
        .filter(|line| !line.trim().is_empty())
        .take(limit)
        .map(|line| {
            redact_text(line, &[])
                .chars()
                .take(4000)
                .collect::<String>()
        })
        .collect();
    tail.reverse();
    if tail.is_empty() {
        CoreError::CommandFailed(message.into())
    } else {
        CoreError::CommandFailed(format!("{message}\n{}", tail.join("\n")))
    }
}

fn service_settled(runtime: &dyn LinuxRuntime, running: bool) -> Option<ServiceState> {
    for attempt in 0..7 {
        let state = service_state(runtime);
        let settled = if running {
            state.active_state == "active" && state.sub_state == "running"
        } else {
            !state.running()
                && state.active_state != "unknown"
                && state.main_pid == 0
                && runtime.list_proc_entries().is_ok_and(|processes| {
                    processes.iter().all(|process| !state.is_daemon(process))
                })
        };
        if settled {
            return Some(state);
        }
        if attempt < 6 {
            runtime.sleep(Duration::from_millis(250));
        }
    }
    None
}

fn control_service(
    runtime: &dyn LinuxRuntime,
    operation: &str,
    state: &ServiceState,
) -> Result<ServiceState, CoreError> {
    if state.configured == Some(false) {
        return Err(CoreError::CommandFailed(
            "The AGY user service is masked or not configured".into(),
        ));
    }
    let output = match runtime.run_command(
        Path::new("systemctl"),
        &["--user", operation, SERVICE],
        &[],
        45,
    ) {
        Ok((code, stdout, stderr)) => {
            if code == 0 {
                if let Some(state) = service_settled(runtime, operation != "stop") {
                    return Ok(state);
                }
            }
            format!("{stderr}\n{stdout}")
        }
        Err(error) => error.to_string(),
    };
    let journal = journal_lines(runtime, 30).unwrap_or_default();
    let command_lines: Vec<_> = output
        .lines()
        .rev()
        .filter(|line| !line.trim().is_empty())
        .take(3)
        .collect();
    Err(command_error(
        &format!("Could not {operation} the AGY user service"),
        command_lines
            .into_iter()
            .rev()
            .chain(journal.iter().map(String::as_str)),
        33,
    ))
}

fn service_data(action: ServiceAction, state: &ServiceState) -> ServiceData {
    ServiceData {
        action,
        service: state.health(),
        version: None,
        logs: Vec::new(),
        details: Some(json!({ "systemd": state })),
    }
}

fn effective_username(runtime: &dyn LinuxRuntime) -> Option<String> {
    let (code, user, _) = runtime
        .run_command(Path::new("id"), &["-un"], &[], 5)
        .ok()?;
    let user = user.trim_end_matches(['\r', '\n']);
    (code == 0 && valid_linger_username(user)).then(|| user.to_owned())
}

fn valid_linger_username(user: &str) -> bool {
    !user.starts_with('-')
        && !user.chars().any(char::is_control)
        && Path::new(user).file_name().and_then(|name| name.to_str()) == Some(user)
}

fn probe_linger(runtime: &dyn LinuxRuntime) -> Option<bool> {
    current_user_linger(runtime, &effective_username(runtime)?)
}

fn current_user_linger(runtime: &dyn LinuxRuntime, user: &str) -> Option<bool> {
    probe_linger_for(
        runtime,
        user,
        Path::new("/run/systemd/system"),
        Path::new("/var/lib/systemd/linger"),
    )
}

fn probe_linger_for(
    runtime: &dyn LinuxRuntime,
    user: &str,
    systemd: &Path,
    markers: &Path,
) -> Option<bool> {
    // The user name is both a loginctl argument and a single marker filename.
    if !valid_linger_username(user) {
        return None;
    }
    match runtime.run_command(
        Path::new("loginctl"),
        &["show-user", user, "-p", "Linger", "--value"],
        &[],
        5,
    ) {
        Ok((0, output, _)) => match output
            .trim()
            .strip_prefix("Linger=")
            .unwrap_or(output.trim())
        {
            "yes" => return Some(true),
            "no" => return Some(false),
            _ => {}
        },
        Err(CoreError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied => {
            return None;
        }
        Ok((_, stdout, stderr))
            if [&stdout, &stderr].into_iter().any(|text| {
                let text = text.to_ascii_lowercase();
                [
                    "permission denied",
                    "access denied",
                    "operation not permitted",
                ]
                .iter()
                .any(|reason| text.contains(reason))
            }) =>
        {
            return None;
        }
        _ => {}
    }
    match fs::symlink_metadata(markers.join(user)) {
        Ok(metadata) if metadata.is_file() => Some(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound && systemd.is_dir() => Some(false),
        _ => None,
    }
}

#[cfg(unix)]
pub fn linger_enabled() -> Option<bool> {
    probe_linger(&RealLinuxRuntime::default())
}

pub fn service_with(
    paths: &Paths,
    action: ServiceAction,
    lines: Option<usize>,
    runtime: &dyn LinuxRuntime,
) -> Result<ServiceData, CoreError> {
    #[cfg(target_os = "linux")]
    if let Some(hub) = hub_alias::observe(&paths.gemini_dir())? {
        if !matches!(action, ServiceAction::Status | ServiceAction::Logs) {
            return Err(CoreError::blocked("The exact same-user Linux AGY CLI Hub aliases are recognized in read-only mode. LoginFerry cannot safely switch, stop, restart, or upgrade this Hub layout yet; use its owning native client, preserving both aliases."));
        }
        let state = service_state_for(runtime, HUB_SERVICE);
        let logs = if action == ServiceAction::Logs {
            journal_lines_for(runtime, lines.unwrap_or(200), HUB_SERVICE)?
        } else {
            vec![]
        };
        return Ok(ServiceData {
            action,
            service: ServiceHealth {
                name: HUB_SERVICE.into(),
                running: state.running(),
            },
            version: None, // status must not invoke the native CLI for this layout
            logs,
            details: Some(
                json!({"systemd":state,"hub_alias_read_only":true,"session_marker_present":hub.session_present,"credential_writer_supported":false}),
            ),
        });
    }
    let store = AgyStore::new(paths);
    let _lock = match action {
        ServiceAction::Status | ServiceAction::Logs => None,
        _ => Some(store.lock_clear()?),
    };
    let mutating = !matches!(action, ServiceAction::Status | ServiceAction::Logs);
    let native = native_lease(paths, SharedNativeScope::Linux, mutating)?;
    if mutating {
        native.require_clear()?;
    }
    let state = service_state(runtime);
    let result = match action {
        ServiceAction::Status => {
            let observed = activity(paths, runtime, &state);
            Ok(ServiceData {
                version: runtime
                    .agy_path()
                    .ok()
                    .and_then(|binary| agy_version(runtime, &binary)),
                details: Some(json!({
                    "systemd": state,
                    "activity": observed.state,
                    "external_process_count": observed.external.len(),
                    "linger_enabled": probe_linger(runtime),
                })),
                ..service_data(action, &state)
            })
        }
        ServiceAction::Logs => Ok(ServiceData {
            logs: journal_lines(runtime, lines.unwrap_or(200))?,
            ..service_data(action, &state)
        }),
        ServiceAction::Start | ServiceAction::Stop | ServiceAction::Restart => {
            let operation = match action {
                ServiceAction::Start => "start",
                ServiceAction::Stop => "stop",
                _ => "restart",
            };
            if state.configured != Some(false) {
                native.mark_pending()?;
            }
            let settled = control_service(runtime, operation, &state)?;
            Ok(service_data(action, &settled))
        }
        ServiceAction::Upgrade => upgrade(paths, runtime, state, &native),
        ServiceAction::EnableLinger => {
            let user = effective_username(runtime).ok_or_else(|| {
                CoreError::CommandFailed(
                    "Could not resolve the effective user's name for linger".into(),
                )
            })?;
            native.mark_pending()?;
            let (code, stdout, stderr) = runtime
                .run_command(Path::new("loginctl"), &["enable-linger", &user], &[], 15)
                .map_err(|error| {
                    CoreError::CommandFailed(format!("Could not enable linger: {error}"))
                })?;
            if code != 0 {
                return Err(command_error(
                    "Could not enable linger",
                    stdout.lines().chain(stderr.lines()),
                    3,
                ));
            }
            if current_user_linger(runtime, &user) != Some(true) {
                return Err(CoreError::CommandFailed(
                    "loginctl finished, but linger could not be verified".into(),
                ));
            }
            Ok(ServiceData {
                details: Some(json!({ "systemd": state, "linger_enabled": true })),
                ..service_data(action, &state)
            })
        }
    };
    if mutating && result.is_ok() {
        clear_native_pending(paths, &native)?;
    }
    result
}

fn upgrade(
    paths: &Paths,
    runtime: &dyn LinuxRuntime,
    mut state: ServiceState,
    native: &crate::native_lock::NativeLockSet,
) -> Result<ServiceData, CoreError> {
    let observed = preflight(paths, runtime, &state, false)?;
    let was_running = state.active_state == "active";
    if !was_running && observed.daemon_running {
        return Err(CoreError::blocked("An AGY daemon process is still running"));
    }
    let binary = runtime.agy_path()?;
    let previous_version = agy_version(runtime, &binary);
    native.mark_pending()?;
    let outcome = runtime.run_update(&binary, UPDATE_TIMEOUT)?;
    let problem = match (outcome.abort, outcome.exit_code) {
        (Some(UpdateAbort::Interactive), _) => Some("AGY update requires interactive input"),
        (Some(UpdateAbort::Timeout), _) => Some("AGY update timed out"),
        (None, Some(0)) => None,
        _ => Some("AGY update failed"),
    };
    if let Some(problem) = problem {
        return Err(command_error(
            problem,
            outcome.lines.iter().map(String::as_str),
            30,
        ));
    }
    let binary = runtime.agy_path()?;
    let version = agy_version(runtime, &binary).ok_or_else(|| {
        command_error(
            "Could not read the AGY version after updating",
            outcome.lines.iter().map(String::as_str),
            30,
        )
    })?;
    state = service_state(runtime);
    if was_running {
        if let Err(error) = preflight(paths, runtime, &state, false) {
            return Err(CoreError::PreflightBlocked {
                message: format!("AGY updated to {version}. Service restart blocked. {error}"),
                details: Some(json!({ "previous_version": previous_version, "version": version })),
            });
        }
        control_service(runtime, "restart", &state)?;
        state = service_state(runtime);
        if state.active_state != "active" || state.sub_state != "running" {
            let journal = journal_lines(runtime, 30).unwrap_or_default();
            return Err(command_error(
                "AGY updated but the user service did not stay running",
                journal.iter().map(String::as_str),
                30,
            ));
        }
    }
    Ok(ServiceData {
        version: Some(version),
        details: Some(json!({ "systemd": state, "previous_version": previous_version })),
        ..service_data(ServiceAction::Upgrade, &state)
    })
}

pub fn process_health_with(runtime: &dyn LinuxRuntime) -> Vec<ProcessHealth> {
    health_with(runtime).0
}

fn health_with(runtime: &dyn LinuxRuntime) -> (Vec<ProcessHealth>, Option<ServiceHealth>) {
    let state = service_state(runtime);
    health_from_processes(&state, runtime.list_proc_entries())
}

fn health_from_processes(
    state: &ServiceState,
    observed: Result<Vec<ProcProcess>, CoreError>,
) -> (Vec<ProcessHealth>, Option<ServiceHealth>) {
    let service = state.configured.map(|_| state.health());
    let Ok(processes) = observed else {
        return (Vec::new(), service);
    };
    let (daemon, external): (Vec<_>, Vec<_>) = processes
        .iter()
        .partition(|process| state.is_daemon(process));
    let processes = [("agy", external), (SERVICE, daemon)]
        .into_iter()
        .map(|(name, processes)| ProcessHealth {
            name: name.into(),
            running: !processes.is_empty(),
            pids: processes.into_iter().map(|process| process.pid).collect(),
        })
        .collect();
    (processes, service)
}

fn preflight(
    paths: &Paths,
    runtime: &dyn LinuxRuntime,
    service: &ServiceState,
    force_stop_external: bool,
) -> Result<Activity, CoreError> {
    if service.load_state == "masked" {
        return Err(CoreError::blocked("The AGY user service is masked"));
    }
    if service.transitioning() {
        return Err(CoreError::blocked("The AGY user service is changing state"));
    }
    let activity = activity(paths, runtime, service);
    if activity.state == ActivityState::Unknown
        || (!force_stop_external
            && (activity.state == ActivityState::Busy || !activity.external.is_empty()))
    {
        return Err(CoreError::PreflightBlocked {
            message: "AGY has active sessions or its idle state could not be confirmed".into(),
            details: Some(json!({
                "systemd": service,
                "activity": activity.state,
                "external_pids": activity.external.iter().map(|process| process.pid).collect::<Vec<_>>(),
            })),
        });
    }
    Ok(activity)
}

fn same_process(left: &ProcProcess, right: &ProcProcess) -> bool {
    left.pid == right.pid && left.start_time == right.start_time
}

fn require_same_scope(
    confirmed: &[ProcProcess],
    observed: &[ProcProcess],
) -> Result<(), CoreError> {
    if observed
        .iter()
        .any(|process| !confirmed.iter().any(|prior| same_process(prior, process)))
    {
        return Err(CoreError::blocked(
            "A new external AGY process appeared during preflight",
        ));
    }
    Ok(())
}

fn terminate_external(
    paths: &Paths,
    runtime: &dyn LinuxRuntime,
    processes: &[ProcProcess],
) -> Result<(), CoreError> {
    terminate_external_with(paths, runtime, processes, None)
}

fn terminate_external_with(
    paths: &Paths,
    runtime: &dyn LinuxRuntime,
    processes: &[ProcProcess],
    reviewed: Option<&ReviewedSwitch>,
) -> Result<(), CoreError> {
    let mut pending: Vec<_> = processes.iter().collect();
    for (force, timeout) in [(false, 5000), (true, 2000)] {
        if pending.is_empty() {
            return Ok(());
        }
        if force {
            let state = service_state(runtime);
            let recheck = preflight(paths, runtime, &state, true)?;
            require_same_scope(processes, &recheck.external)?;
        }
        for process in &pending {
            let current = runtime.list_proc_entries()?;
            if current
                .iter()
                .any(|current| !current.daemon && same_process(current, process))
            {
                if let Some(reviewed) = reviewed {
                    // Re-read the activity/turn generation immediately before
                    // dispatch. pidfd protects the exact process, not an AGY
                    // conversation beginning after this last observation.
                    reviewed.activity.require_same(paths, runtime, true, true)?;
                    runtime.signal_confirmed(process, force, &reviewed.image)?;
                } else {
                    runtime.signal_process(process.pid, force)?;
                }
            }
        }
        let start = runtime.now_millis();
        loop {
            let current = runtime.list_proc_entries()?;
            pending.retain(|process| current.iter().any(|current| same_process(current, process)));
            if pending.is_empty() {
                return Ok(());
            }
            let elapsed = runtime.now_millis().saturating_sub(start);
            if elapsed >= timeout {
                break;
            }
            runtime.sleep(Duration::from_millis((timeout - elapsed).min(100)));
        }
    }
    Err(CoreError::blocked(
        "External AGY processes are still running",
    ))
}

/// A supported version narrows the possible layout; native file existence
/// decides which *single* layout is actually present. The same verified 1.6.4
/// release has been observed with both legacy and unified CLI-only layouts.
fn native_layout(
    paths: &Paths,
    runtime: &dyn LinuxRuntime,
) -> Result<(UnixLayout, bool), CoreError> {
    let version = runtime
        .agy_path()
        .and_then(|binary| runtime.run_command(&binary, &["--version"], &[], 5));
    let Ok((0, stdout, _)) = version else {
        return Err(CoreError::blocked(
            "The installed AGY version could not be verified; preserve native credentials",
        ));
    };
    let sources = Sources::read(&paths.gemini_dir())?;
    if sources.desktop.is_some() {
        return Err(CoreError::blocked(
            "A desktop credential source is present; shared CLI-only switching is not authorized",
        ));
    }
    let version = stdout.trim();
    let selected = choose_observed_cli_layout(version, sources.layout, sources.cli.is_some())?;
    let modern = super::slots::unix_layout::alternate_isolated_layout_supported(version);
    if modern {
        let token = parse_cli_token(
            sources
                .cli
                .as_deref()
                .ok_or_else(|| CoreError::blocked("The native CLI credential is missing"))?,
        )?;
        if token.id_token_email.trim().is_empty()
            || !token.region_is_consistent()
            || (!consumer_route(&token) && !project_route(&token))
        {
            return Err(CoreError::blocked("The AGY 1.6.4 CLI identity or billing route is not confirmed; preserve the original credential and confirm the intended billing mode through native reauthorization"));
        }
    }
    Ok((selected, modern))
}
fn choose_observed_cli_layout(
    version: &str,
    observed: Option<UnixLayout>,
    cli_present: bool,
) -> Result<UnixLayout, CoreError> {
    let expected=verified_version_layout(version).ok_or_else(||CoreError::blocked("The installed AGY version's Linux credential layout has not been verified; preserve native credentials"))?;
    match (version,expected,observed,cli_present) {
        (_,_,Some(layout),true) if super::slots::unix_layout::alternate_isolated_layout_supported(version)=>Ok(layout),
        (_,UnixLayout::Legacy,None,false)=>Ok(UnixLayout::Legacy), // existing legacy login bootstrap only
        (_,layout,Some(observed),true) if layout==observed=>Ok(layout),
        _=>Err(CoreError::blocked("The observed native CLI credential layout is unavailable or not supported by the verified version; preserve the files")),
    }
}
fn require_native_layout(
    paths: &Paths,
    runtime: &dyn LinuxRuntime,
    layout: UnixLayout,
    strict_billing: bool,
) -> Result<(), CoreError> {
    if native_layout(paths, runtime)? != (layout, strict_billing) {
        return Err(CoreError::blocked("The installed AGY version or observed credential layout changed; preserve the transaction and native credentials"));
    }
    Ok(())
}

/// Shared switches deliberately support CLI-only sources. A desktop counterpart
/// (even an empty file) needs a proven dual-source transaction, not a copy or
/// a first-file fallback. Sources also refuses mixed old/unified paths.
fn checked_cli(paths: &Paths, layout: UnixLayout) -> Result<Option<Vec<u8>>, CoreError> {
    let sources = Sources::read(&paths.gemini_dir())?;
    sources.require_layout(layout)?;
    if sources.desktop.is_some() {
        return Err(CoreError::blocked("An AGY desktop credential source is present. Shared Linux switching is supported only for the native CLI-only layout; preserve both files"));
    }
    Ok(sources.cli)
}

fn consumer_route(token: &AgyOAuthTokenFile) -> bool {
    token.auth_method_str() == Some("consumer")
        && token.project_id.is_none()
        && token.region_is_consistent()
        && token.effective_location().is_none()
}
fn project_route(token: &AgyOAuthTokenFile) -> bool {
    token.is_business()
        && token
            .project_id
            .as_deref()
            .is_some_and(|id| !id.trim().is_empty())
}

fn require_switch_route(
    runtime: &dyn LinuxRuntime,
    layout: UnixLayout,
    token: &AgyOAuthTokenFile,
    daemon_running: bool,
) -> Result<(), CoreError> {
    if runtime.adc_mode_present() {
        return Err(CoreError::blocked("AGY_ADC_AUTH is present. ADC is not supported for Remote Control; select the supported provider login mode yourself before switching. No daemon or credential was changed"));
    }
    let consumer = consumer_route(token);
    let project = project_route(token);
    if !token.region_is_consistent()
        || (token.auth_method_str() == Some("consumer") && !consumer)
        || (layout == UnixLayout::Unified && !consumer && !project)
    {
        return Err(CoreError::blocked("The saved AGY credential's billing route is not confirmed; reauthorize with the provider before switching"));
    }
    if daemon_running && !consumer {
        return Err(CoreError::blocked("AGY Remote Control is running and the target is a Google Cloud or unconfirmed subscription credential. Stop/resolve Remote Control yourself with the provider before switching; no daemon or credential was changed"));
    }
    Ok(())
}

/// Compare the observed provider grant and verified subject rather than merely
/// a filename/email. A changed refresh grant with no established previous
/// subject cannot be silently assigned to the same person.
fn known_subject(vault: &AgyVault, raw: &[u8], token: &AgyOAuthTokenFile) -> Option<String> {
    let declared = token_sub(token);
    if !declared.starts_with("unverified:") {
        return Some(declared);
    }
    vault
        .active_slot(raw, token)
        .filter(|slot| !slot.account_sub.starts_with("unverified:"))
        .map(|slot| slot.account_sub.clone())
}

fn confirmed_source_subject(
    vault: &AgyVault,
    raw: &[u8],
    token: &AgyOAuthTokenFile,
) -> Result<Option<String>, CoreError> {
    let subject = known_subject(vault, raw, token);
    let fingerprint = refresh_hash(token);
    if vault.credentials.iter().any(|slot| {
        slot.refresh_hash == fingerprint && route_evidence_conflicts(&slot.token_payload, token)
    }) {
        return Err(CoreError::AgyIdentityMismatch);
    }
    if let Some(subject) = subject.as_deref() {
        if vault.credentials.iter().any(|slot| {
            slot.refresh_hash == fingerprint
                && !slot.account_sub.starts_with("unverified:")
                && slot.account_sub != subject
        }) {
            return Err(CoreError::AgyIdentityMismatch);
        }
    }
    Ok(subject)
}

fn route_evidence_conflicts(before: &AgyOAuthTokenFile, after: &AgyOAuthTokenFile) -> bool {
    before.conflicts_with(after)
        || before.region_conflicts_with(after)
        || before
            .auth_method_str()
            .zip(after.auth_method_str())
            .is_some_and(|(first, last)| {
                first != last && !(before.is_business() && after.is_business())
            })
        || after
            .project_id
            .as_ref()
            .is_some_and(|project| before.project_id.as_ref() != Some(project))
        || before
            .license_type
            .as_deref()
            .zip(after.license_type.as_deref())
            .is_some_and(|(a, b)| !a.eq_ignore_ascii_case(b))
        || before
            .wif_provider
            .as_deref()
            .zip(after.wif_provider.as_deref())
            .is_some_and(|(a, b)| a != b)
}

// A refresh grant can rotate legitimately. A new GCP grant needs the same
// known billing route and subtype, not just a matching project or email.
fn exact_rotation_route(before: &AgyOAuthTokenFile, after: &AgyOAuthTokenFile) -> bool {
    if before.auth_method_str() != after.auth_method_str()
        || before.project_id != after.project_id
        || before.wif_provider != after.wif_provider
    {
        return false;
    }
    let same_location = match (before.effective_location(), after.effective_location()) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        (None, None) => true,
        _ => false,
    };
    let same_license = match (
        before.license_type.as_deref(),
        after.license_type.as_deref(),
    ) {
        (Some(a), Some(b)) => !a.trim().is_empty() && a.eq_ignore_ascii_case(b),
        (None, None) => consumer_route(before),
        _ => false,
    };
    same_location && same_license && (consumer_route(after) || project_route(after))
}

fn require_same_unified_source(
    vault: &AgyVault,
    before: &[u8],
    after: &[u8],
) -> Result<(), CoreError> {
    let first = parse_cli_token(before)?;
    let last = parse_cli_token(after)?;
    let first_sub = confirmed_source_subject(vault, before, &first)?;
    let last_sub = confirmed_source_subject(vault, after, &last)?;
    let changed_grant = refresh_hash(&first) != refresh_hash(&last);
    let changed_known_slot = vault
        .active_slot(before, &first)
        .zip(vault.active_slot(after, &last))
        .is_some_and(|(a, b)| a.credential_id != b.credential_id);
    if first.id_token_email.trim().is_empty()
        || !first
            .id_token_email
            .eq_ignore_ascii_case(&last.id_token_email)
        || route_evidence_conflicts(&first, &last)
        || changed_known_slot
        || !first.region_is_consistent()
        || !last.region_is_consistent()
        || first_sub
            .as_ref()
            .zip(last_sub.as_ref())
            .is_some_and(|(a, b)| a != b)
        || (changed_grant
            && (first_sub.is_none()
                || first_sub != last_sub
                || !exact_rotation_route(&first, &last)))
    {
        return Err(CoreError::blocked("The AGY unified CLI credential changed identity or billing route; no target credential was written"));
    }
    Ok(())
}

use crate::app::agy_switch_intent::Check as AgyIntentCheck;
use acct_protocol::{
    AgyCredentialSource, AgyIntentLayout, AgyIntentProcessPlan, AgyIntentSourcePresence,
    AgySwitchIntentAccount,
};

struct IntentRun<'a, 'b> {
    check: &'a mut AgyIntentCheck<'b>,
    pinned_path: &'a Path,
}

struct ReviewedSwitch {
    activity: ReviewedActivity,
    image: ReviewedExecutable,
    target: AgySwitchIntentAccount,
    subject: String,
    token: AgyOAuthTokenFile,
    app_keys: Option<Vec<u8>>,
    settings_evidence: Option<[u8; 32]>,
}

fn legacy_app_keys(
    paths: &Paths,
    layout: UnixLayout,
    strict_billing: bool,
) -> Result<Option<Vec<u8>>, CoreError> {
    if layout != UnixLayout::Legacy || strict_billing {
        return Ok(None);
    }
    super::read_app_storage(paths)?
        .map(|app| {
            let username = app.state.get(super::APP_STORAGE_USERNAME);
            let tos = app.state.get(super::APP_STORAGE_GCP_TOS);
            encode_json(&(username.is_some(), username, tos.is_some(), tos))
        })
        .transpose()
}

impl ReviewedSwitch {
    fn require_target(&self, slot: &super::slots::AgyCredentialSlot) -> Result<(), CoreError> {
        let token = &slot.token_payload;
        if self.target.credential_id.as_deref() != Some(slot.credential_id.as_str())
            || self.subject != slot.account_sub
            || !self.same_route(token)?
            || (refresh_hash(token) != refresh_hash(&self.token)
                && !exact_rotation_route(&self.token, token))
        {
            return Err(CoreError::blocked("The verified AGY authorization no longer matches the reviewed identity and billing route; inspect the saved grant"));
        }
        Ok(())
    }
    fn same_route(&self, token: &AgyOAuthTokenFile) -> Result<bool, CoreError> {
        let normalized = |s: Option<&str>| s.map(str::to_ascii_lowercase);
        Ok(
            super::intent_binding::intent_route(token)? == self.target.route
                && token
                    .id_token_email
                    .eq_ignore_ascii_case(&self.token.id_token_email)
                && token.auth_method_str() == self.token.auth_method_str()
                && token.project_id == self.token.project_id
                && normalized(token.effective_location())
                    == normalized(self.token.effective_location())
                && normalized(token.license_type.as_deref())
                    == normalized(self.token.license_type.as_deref())
                && token.wif_provider == self.token.wif_provider,
        )
    }
    fn require_app(
        &self,
        paths: &Paths,
        layout: UnixLayout,
        strict_billing: bool,
    ) -> Result<(), CoreError> {
        if legacy_app_keys(paths, layout, strict_billing)? != self.app_keys {
            return Err(reviewed_changed());
        }
        Ok(())
    }
    fn confirm_result(
        &self,
        paths: &Paths,
        layout: UnixLayout,
        store: &AgyStore<'_>,
    ) -> Result<(), CoreError> {
        let vault = store.load()?;
        let id = self
            .target
            .credential_id
            .as_deref()
            .ok_or_else(reviewed_changed)?;
        let slot = vault.slot(id).ok_or_else(reviewed_changed)?;
        self.require_target(slot)?;
        let account = vault
            .accounts
            .iter()
            .find(|a| a.sub == self.subject)
            .ok_or_else(reviewed_changed)?;
        if account.disabled || slot.alias(account) != self.target.alias {
            return Err(reviewed_changed());
        }
        let raw = checked_cli(paths, layout)?.ok_or_else(reviewed_changed)?;
        let actual = parse_cli_token(&raw)?;
        if !self.same_route(&actual)?
            || refresh_hash(&actual) != slot.refresh_hash
            || known_subject(&vault, &raw, &actual).as_deref() != Some(self.subject.as_str())
            || vault.active.as_ref() != Some(&ActiveAgyRecord::new(slot, &actual, &raw))
        {
            return Err(CoreError::RecoveryRequired("The reviewed AGY switch result was not confirmed by the selected native credential and saved active record; inspect it without repeating the operation".into()));
        }
        Ok(())
    }
}

struct SwitchContext<'a> {
    store: AgyStore<'a>,
    layout: UnixLayout,
    strict_billing: bool,
    runtime: &'a dyn LinuxRuntime,
    runner: &'a dyn AgyCliRunner,
    userinfo: &'a dyn UserInfoClient,
}

struct SwitchExecution<'a> {
    service: &'a ServiceState,
    external: &'a [ProcProcess],
    expected_live: Option<&'a [u8]>,
    force_stop_external: bool,
    reviewed: Option<&'a ReviewedSwitch>,
}
struct SwitchTarget {
    id: String,
    prior_refresh_hashes: Vec<String>,
}

pub fn switch_with(
    paths: &Paths,
    alias: &str,
    force_stop_external: bool,
    dry_run: bool,
    runtime: &dyn LinuxRuntime,
    runner: &dyn AgyCliRunner,
    userinfo: &dyn UserInfoClient,
) -> Result<SwitchData, CoreError> {
    switch_with_options(
        paths,
        alias,
        SwitchOptions {
            force_stop_external,
            dry_run,
            expected: None,
        },
        runtime,
        runner,
        userinfo,
    )
}

fn switch_with_options(
    paths: &Paths,
    alias: &str,
    options: SwitchOptions<'_>,
    runtime: &dyn LinuxRuntime,
    runner: &dyn AgyCliRunner,
    userinfo: &dyn UserInfoClient,
) -> Result<SwitchData, CoreError> {
    switch_with_options_impl(paths, alias, options, runtime, runner, userinfo, None)
}

fn switch_reviewed_with(
    paths: &Paths,
    check: &mut AgyIntentCheck<'_>,
    runtime: &dyn LinuxRuntime,
    runner: &dyn AgyCliRunner,
    userinfo: &dyn UserInfoClient,
    pinned_path: &Path,
) -> Result<SwitchData, CoreError> {
    if check.request.reload_desktop_servers {
        return Err(reviewed_changed());
    }
    // Multiple saved grants can share the account alias; resolve the exact
    // requested UUID, then independently require its displayed alias.
    let alias = check.request.credential_id.clone();
    let options = SwitchOptions {
        force_stop_external: check.request.force_stop_external,
        dry_run: check.dry_run(),
        expected: None,
    };
    switch_with_options_impl(
        paths,
        &alias,
        options,
        runtime,
        runner,
        userinfo,
        Some(IntentRun { check, pinned_path }),
    )
}

fn switch_with_options_impl(
    paths: &Paths,
    alias: &str,
    options: SwitchOptions<'_>,
    runtime: &dyn LinuxRuntime,
    runner: &dyn AgyCliRunner,
    userinfo: &dyn UserInfoClient,
    mut review: Option<IntentRun<'_, '_>>,
) -> Result<SwitchData, CoreError> {
    let SwitchOptions {
        force_stop_external,
        dry_run,
        expected,
    } = options;
    #[cfg(target_os = "linux")]
    if hub_alias::observe(&paths.gemini_dir())?.is_some() {
        return Err(CoreError::blocked("The Linux AGY CLI Hub credential aliases are recognized for read-only inspection only. Shared switching is not supported; no link or service was changed."));
    }
    let store = AgyStore::new(paths);
    let _lock = if dry_run {
        let lock = crate::vault::OperationLock::acquire_existing_shared(&paths.data_dir)?;
        super::require_tx_clear(&paths.data_dir)?;
        lock
    } else {
        Some(store.lock_clear()?)
    };
    let native = native_lease(paths, SharedNativeScope::Linux, !dry_run)?;
    native.require_clear()?;
    let reviewed_runtime = if let Some(review) = review.as_ref() {
        let executable = runtime.reviewed_executable()?;
        if executable.path != review.pinned_path {
            return Err(reviewed_changed());
        }
        Some(ReviewedRuntime {
            inner: runtime,
            executable,
            version: RefCell::new(None),
        })
    } else {
        None
    };
    let reviewed_runner = reviewed_runtime.as_ref().map(|runtime| ReviewedRunner {
        inner: runner,
        runtime,
    });
    let runtime: &dyn LinuxRuntime = reviewed_runtime.as_ref().map_or(runtime, |r| r);
    let runner: &dyn AgyCliRunner = reviewed_runner.as_ref().map_or(runner, |r| r);
    let (layout, strict_billing) = native_layout(paths, runtime)?;
    let route_policy = if strict_billing {
        UnixLayout::Unified
    } else {
        layout
    };
    if runner.unix_layout(paths)? != layout {
        return Err(CoreError::blocked(
            "The AGY runner and selected native layout disagree",
        ));
    }
    let context = SwitchContext {
        store,
        layout,
        strict_billing,
        runtime,
        runner,
        userinfo,
    };
    let initial_raw = checked_cli(paths, layout)?;
    if strict_billing || layout == UnixLayout::Unified {
        let raw=initial_raw.as_deref().ok_or_else(|| CoreError::blocked("No observed unified AGY CLI credential; complete native provider login before switching"))?;
        let token = parse_cli_token(raw)?;
        if token.id_token_email.trim().is_empty()
            || !token.region_is_consistent()
            || (!consumer_route(&token) && !project_route(&token))
        {
            return Err(CoreError::blocked(
                "The existing unified AGY login identity or billing route could not be confirmed",
            ));
        }
    }
    let state = service_state(runtime);
    let (mut vault, vault_version) = if review.is_some() {
        context.store.load_with_version()?
    } else {
        (context.store.load()?, None)
    };
    if strict_billing || layout == UnixLayout::Unified {
        if let Some(raw) = initial_raw.as_deref() {
            let token = parse_cli_token(raw)?;
            confirmed_source_subject(&vault, raw, &token)?;
            if vault
                .pending_refresh
                .get(&refresh_hash(&token))
                .is_some_and(|pending| refresh_hash(pending) != refresh_hash(&token))
            {
                return Err(CoreError::RecoveryRequired("The current unified AGY grant has a pending replacement. Resolve the provider login and pending authorization locally before switching".into()));
            }
        }
    }
    let (account, slot) = vault.resolve_switch_target(alias)?;
    let running = state.running()
        || state.main_pid != 0
        || runtime
            .list_proc_entries()?
            .iter()
            .any(|process| state.is_daemon(process));
    require_switch_route(runtime, route_policy, &slot.token_payload, running)?;
    if (strict_billing || layout == UnixLayout::Unified) && running {
        let outgoing = parse_cli_token(
            initial_raw
                .as_deref()
                .ok_or_else(|| CoreError::blocked("The observed unified source is missing"))?,
        )?;
        require_switch_route(runtime, route_policy, &outgoing, true)?;
    }
    let (reviewed_activity_snapshot, initial) = if review.is_some() {
        let (snapshot, activity) = reviewed_activity(paths, runtime, &state, force_stop_external)?;
        (Some(snapshot), activity)
    } else {
        (
            None,
            preflight(paths, runtime, &state, force_stop_external)?,
        )
    };
    require_switch_route(
        runtime,
        route_policy,
        &slot.token_payload,
        initial.daemon_running,
    )?;
    if let Some(expected) = expected {
        expected.check(slot, initial_raw.as_deref())?;
    }
    context
        .store
        .check_switch_idle(&vault, &slot.credential_id)?;
    let reviewed = if let Some(review) = review.as_mut() {
        let (current, target) = super::intent_binding::observe_intent_accounts(
            &vault,
            account,
            slot,
            initial_raw.as_deref(),
            review.check.request,
        )?;
        if vault.switch_pending_conflict(slot) {
            return Err(reviewed_changed());
        }
        let app_keys = legacy_app_keys(paths, layout, strict_billing)?;
        let settings_evidence = if strict_billing {
            Some(
                super::settings_route::Plan::prepare(&paths.gemini_dir(), &slot.token_payload)?
                    .evidence()?,
            )
        } else {
            None
        };
        let activity = reviewed_activity_snapshot.ok_or_else(reviewed_changed)?;
        let image = reviewed_runtime.as_ref().ok_or_else(reviewed_changed)?;
        image.require_image()?;
        let version = image.version.borrow();
        let version = version.as_deref().ok_or_else(reviewed_changed)?;
        let layout_wire = match layout {
            UnixLayout::Legacy => AgyIntentLayout::LinuxLegacy,
            UnixLayout::Unified => AgyIntentLayout::LinuxUnified,
        };
        let sources = [
            (
                AgyCredentialSource::LegacyCli,
                layout == UnixLayout::Legacy && initial_raw.is_some(),
            ),
            (AgyCredentialSource::LegacyDesktop, false),
            (
                AgyCredentialSource::UnifiedCli,
                layout == UnixLayout::Unified && initial_raw.is_some(),
            ),
            (AgyCredentialSource::UnifiedDesktop, false),
        ]
        .into_iter()
        .map(|(source, present)| AgyIntentSourcePresence { source, present })
        .collect();
        let process_plan = AgyIntentProcessPlan {
            external_pids: activity.external.iter().map(|(pid, _)| *pid).collect(),
            restart_daemon: activity.service.active_state == "active",
            ..Default::default()
        };
        let activity_version = encode_json(&activity)?;
        let slot_version = encode_json(slot)?;
        let account_version = encode_json(account)?;
        let image_object = encode_json(&(image.executable.device, image.executable.inode))?;
        review.check.observe(
            current,
            target.clone(),
            layout_wire,
            sources,
            process_plan,
            &[
                vault_version.as_deref(),
                initial_raw.as_deref(),
                Some(&slot_version),
                Some(&account_version),
                Some(image.executable.path.as_os_str().as_encoded_bytes()),
                Some(&image.executable.digest),
                Some(&image_object),
                Some(version.as_bytes()),
                Some(&activity_version),
                app_keys.as_deref(),
                settings_evidence.as_ref().map(|v| v.as_slice()),
            ],
        )?;
        // Keep exact observations inside the operation/native guards.
        activity.require_same(paths, runtime, force_stop_external, false)?;
        if context.store.raw_version()? != vault_version
            || checked_cli(paths, layout)? != initial_raw
            || legacy_app_keys(paths, layout, strict_billing)? != app_keys
            || (if strict_billing {
                Some(
                    super::settings_route::Plan::prepare(&paths.gemini_dir(), &slot.token_payload)?
                        .evidence()?,
                )
            } else {
                None
            }) != settings_evidence
        {
            return Err(reviewed_changed());
        }
        Some(ReviewedSwitch {
            activity,
            image: image.executable.clone(),
            target,
            subject: slot.account_sub.clone(),
            token: slot.token_payload.clone(),
            app_keys,
            settings_evidence,
        })
    } else {
        None
    };
    let target_alias = slot.alias(account).to_owned();
    let (state, observed, target) = if dry_run {
        (state, initial, None)
    } else {
        let id = slot.credential_id.clone();
        let mut prior_refresh_hashes = vec![slot.refresh_hash.clone()];
        prior_refresh_hashes.extend(
            vault
                .pending_refresh
                .iter()
                .filter(|(_, token)| refresh_hash(token) == slot.refresh_hash)
                .map(|(source, _)| source.clone()),
        );
        context
            .store
            .verify_slot(&mut vault, &id, runner, userinfo)?;
        require_native_layout(paths, runtime, layout, strict_billing)?;
        if checked_cli(paths, layout)? != initial_raw {
            return Err(CoreError::blocked("The active AGY CLI credential changed during isolated verification; refresh and confirm the switch again"));
        }
        let state = service_state(runtime);
        let observed = preflight(paths, runtime, &state, force_stop_external)?;
        require_same_scope(&initial.external, &observed.external)?;
        if let Some(reviewed) = &reviewed {
            reviewed
                .activity
                .require_same(paths, runtime, force_stop_external, false)?;
            reviewed.require_app(paths, layout, strict_billing)?;
        }
        let verified = vault
            .slot(&id)
            .ok_or_else(|| CoreError::Internal("Verified AGY slot is missing".into()))?;
        if let Some(reviewed) = &reviewed {
            reviewed.require_target(verified)?;
        }
        require_switch_route(
            runtime,
            route_policy,
            &verified.token_payload,
            observed.daemon_running,
        )?;
        let target = SwitchTarget {
            id,
            prior_refresh_hashes,
        };
        (state, observed, Some(target))
    };
    let was_running = state.active_state == "active";
    let sessions = external_sessions(&observed.external, dry_run);
    let mut actions = vec!["Verify the target credential in isolation".into()];
    if !observed.external.is_empty() {
        actions.push("Stop the observed external AGY processes".into());
    }
    if was_running {
        actions.push("Stop the AGY user service".into());
    }
    actions.push("Archive the outgoing credential and activate the target slot".into());
    if was_running {
        actions.push("Start the AGY user service".into());
    }
    if let Some(target) = target {
        // Native stop/write is journalled by execute; fence the real resource
        // before any of those effects, even if journal creation is interrupted.
        native.mark_pending()?;
        let result = context.execute(
            &mut vault,
            &target,
            SwitchExecution {
                service: &state,
                external: &observed.external,
                expected_live: initial_raw.as_deref(),
                force_stop_external,
                reviewed: reviewed.as_ref(),
            },
        );
        let outcome = rollback_on_error_with(&context.store, runtime, result, reviewed.is_some());
        if outcome.is_ok() {
            if let Some(reviewed) = &reviewed {
                // The write may have completed already; an unconfirmed
                // receipt leaves the coordination fence for inspection.
                reviewed.confirm_result(paths, layout, &context.store)?;
            }
        }
        if !super::has_pending_tx(&paths.data_dir)? {
            clear_native_pending(paths, &native)?;
        }
        outcome?;
    }
    Ok(SwitchData {
        dry_run,
        provider: AccountProvider::Agy,
        target_alias,
        scope: None,
        state_backend: None,
        actions,
        rollback_available: false,
        sessions,
    })
}

/// Describe the external `agy` processes this switch interrupts.
///
/// The observed processes are already resolved against `conversation_summaries.db`,
/// so each session carries the conversation a user can reattach after the switch.
fn external_sessions(external: &[ProcProcess], dry_run: bool) -> Vec<SessionSummary> {
    external
        .iter()
        .map(|process| {
            let cwd = home_string(&process.cwd);
            SessionSummary {
                provider: AccountProvider::Agy,
                pid: Some(process.pid),
                cwd: (!cwd.is_empty()).then_some(cwd),
                conversation_id: process.conversation_id.clone(),
                title: process.conversation_title.clone(),
                job_id: None,
                alias: None,
                resume_command: process
                    .conversation_id
                    .as_ref()
                    .map(|id| format!("agy --conversation {id}")),
                restart_hint: None,
                interrupted: !dry_run,
            }
        })
        .collect()
}

#[cfg(test)]
fn rollback_on_error(
    store: &AgyStore<'_>,
    runtime: &dyn LinuxRuntime,
    result: Result<(), CoreError>,
) -> Result<(), CoreError> {
    rollback_on_error_with(store, runtime, result, false)
}

fn rollback_on_error_with(
    store: &AgyStore<'_>,
    runtime: &dyn LinuxRuntime,
    result: Result<(), CoreError>,
    reviewed: bool,
) -> Result<(), CoreError> {
    result.map_err(|original| {
        if (reviewed || matches!(&original, CoreError::RecoveryRequired(_)))
            && read_tx(&store.paths.data_dir)
                .ok()
                .flatten()
                .is_some_and(|record| {
                    (matches!(
                        record.platform.as_str(),
                        "linux-unified" | "linux-settings-v1-legacy" | "linux-settings-v1-unified"
                    ) || (reviewed && record.platform == "linux"))
                        && record.phase == AgyTxPhase::Stopping
                })
        {
            // A failure while verifying/archiving the original grant can leave
            // its raw bytes unchanged but its refresh authorization superseded.
            // Keep the journal rather than restart an unproven original.
            return recovery_failed(store, original);
        }
        // The durable phase governs recovery, including a journal write that
        // replaced the file before its final directory sync reported an error.
        match recover_locked(store, runtime) {
            Ok(_) => original,
            Err(error) => {
                CoreError::RecoveryRequired(format!("{error}\nSwitch failed. {original}"))
            }
        }
    })
}

fn journal_platform(layout: UnixLayout, payload: &AgyTransactionPayload) -> &'static str {
    if payload.settings_route.is_some() {
        match layout {
            UnixLayout::Legacy => "linux-settings-v1-legacy",
            UnixLayout::Unified => "linux-settings-v1-unified",
        }
    } else {
        layout.platform()
    }
}
impl SwitchContext<'_> {
    fn execute(
        &self,
        vault: &mut AgyVault,
        target: &SwitchTarget,
        execution: SwitchExecution<'_>,
    ) -> Result<(), CoreError> {
        let SwitchExecution {
            service,
            external,
            expected_live,
            force_stop_external,
            reviewed,
        } = execution;
        let data_dir = &self.store.paths.data_dir;
        let path = self.store.paths.gemini_dir().join(self.layout.cli());
        require_native_layout(
            self.store.paths,
            self.runtime,
            self.layout,
            self.strict_billing,
        )?;
        let pre_stop = checked_cli(self.store.paths, self.layout)?;
        if pre_stop.as_deref() != expected_live {
            return Err(CoreError::blocked(
                "The native AGY CLI credential changed before the switch; no account was written",
            ));
        }
        // Legacy desktop onboarding keys retain historical behavior. The observed
        // 1.6.4 Linux CLI-only path never modifies APP storage or provider markers.
        if self.layout == UnixLayout::Legacy && !self.strict_billing {
            let _ = super::read_app_storage(self.store.paths)?;
        }
        let slot = vault
            .slot(&target.id)
            .ok_or_else(|| CoreError::Internal("Verified AGY slot is missing".into()))?;
        let current_service = service_state(self.runtime);
        let current_activity = preflight(
            self.store.paths,
            self.runtime,
            &current_service,
            force_stop_external,
        )?;
        require_same_scope(external, &current_activity.external)?;
        if let Some(reviewed) = reviewed {
            reviewed.activity.require_same(
                self.store.paths,
                self.runtime,
                force_stop_external,
                false,
            )?;
            reviewed.require_app(self.store.paths, self.layout, self.strict_billing)?;
            reviewed.require_target(slot)?;
        }
        if current_service.active_state != service.active_state
            || current_service.main_pid != service.main_pid
        {
            return Err(CoreError::blocked(
                "The AGY service changed during switch preflight",
            ));
        }
        require_switch_route(
            self.runtime,
            if self.strict_billing {
                UnixLayout::Unified
            } else {
                self.layout
            },
            &slot.token_payload,
            current_activity.daemon_running,
        )?;
        let settings_plan = if self.strict_billing {
            Some(super::settings_route::Plan::prepare(
                &self.store.paths.gemini_dir(),
                &slot.token_payload,
            )?)
        } else {
            None
        };
        if let Some(reviewed) = reviewed {
            if settings_plan
                .as_ref()
                .map(|plan| plan.evidence())
                .transpose()?
                != reviewed.settings_evidence
            {
                return Err(reviewed_changed());
            }
        }
        let mut payload = AgyTransactionPayload {
            was_running: service.active_state == "active",
            target_credential_id: target.id.clone(),
            old_file_existed: pre_stop.is_some(),
            original_token_b64: pre_stop.as_ref().map(|bytes| STANDARD.encode(bytes)),
            original_jetski_b64: None,
            original_cred_b64: None,
            original_app_storage_b64: None,
            app_storage_existed: false,
            app_storage_prev_username: None,
            app_storage_prev_gcp_tos: None,
            app_storage_written_username: None,
            app_storage_written_gcp_tos: None,
            settings_route: settings_plan.as_ref().map(|plan| plan.record()),
            previous_active: vault.active.clone(),
            interrupted_pids: external.iter().map(|process| process.pid).collect(),
        };
        let save = |phase, payload: &AgyTransactionPayload| {
            save_tx(
                data_dir,
                &self.store.crypto,
                journal_platform(self.layout, payload),
                phase,
                payload,
            )
        };
        save(AgyTxPhase::Stopping, &payload)?;
        if let Some(plan) = &settings_plan {
            plan.require_original()?;
        }
        require_native_layout(
            self.store.paths,
            self.runtime,
            self.layout,
            self.strict_billing,
        )?;
        if checked_cli(self.store.paths, self.layout)? != pre_stop {
            return Err(CoreError::blocked(
                "The native credential changed before stopping AGY; preserve provider state",
            ));
        }
        if let Some(reviewed) = reviewed {
            reviewed.activity.require_same(
                self.store.paths,
                self.runtime,
                force_stop_external,
                false,
            )?;
        }
        if let Some(reviewed) = reviewed {
            terminate_external_with(self.store.paths, self.runtime, external, Some(reviewed))?;
        } else {
            terminate_external(self.store.paths, self.runtime, external)?;
        }
        let stopped = if payload.was_running {
            if let Some(reviewed) = reviewed {
                reviewed.activity.require_same(
                    self.store.paths,
                    self.runtime,
                    force_stop_external,
                    true,
                )?;
            }
            control_service(self.runtime, "stop", service)?
        } else {
            service_state(self.runtime)
        };
        if stopped.running()
            || stopped.active_state == "unknown"
            || stopped.main_pid != 0
            || !self.runtime.list_proc_entries()?.is_empty()
        {
            return Err(CoreError::blocked("AGY processes remain after stopping"));
        }

        require_native_layout(
            self.store.paths,
            self.runtime,
            self.layout,
            self.strict_billing,
        )?;
        let post_stop = checked_cli(self.store.paths, self.layout)?;
        if reviewed.is_some() && pre_stop != post_stop {
            // The stop choice covers the reviewed old login, not a third
            // login installed while exiting, or an unexplained disappearance.
            // Treat access-token renewal on that very same grant as evidence,
            // but a different refresh grant is not proof of an authorized
            // rotation merely because its subject and billing route match.
            let confirmed =
                pre_stop
                    .as_deref()
                    .zip(post_stop.as_deref())
                    .is_some_and(|(before, after)| {
                        let (Ok(first), Ok(last)) =
                            (parse_cli_token(before), parse_cli_token(after))
                        else {
                            return false;
                        };
                        refresh_hash(&first) == refresh_hash(&last)
                            && exact_rotation_route(&first, &last)
                            && known_subject(vault, before, &first)
                                .zip(known_subject(vault, after, &last))
                                .is_some_and(|(a, b)| a == b)
                            && require_same_unified_source(vault, before, after).is_ok()
                    });
            if !confirmed {
                return Err(CoreError::RecoveryRequired("The reviewed outgoing AGY login changed or disappeared while stopping. Preserve the current source and pending journal; no selected target was written or service restarted".into()));
            }
        }
        if self.strict_billing || self.layout == UnixLayout::Unified {
            require_same_unified_source(vault,
                pre_stop.as_deref().ok_or_else(||CoreError::blocked("The checked unified AGY source is missing"))?,
                post_stop.as_deref().ok_or_else(||CoreError::blocked("AGY removed the checked unified source while stopping; preserve provider state"))?)?;
        }
        let archived = match post_stop.as_deref() {
            Some(raw) => self.archive_original(vault, target, pre_stop.as_deref(), raw).map_err(|error| {
                if self.layout == UnixLayout::Unified {
                    CoreError::RecoveryRequired(format!("Could not confirm and archive the stopped AGY grant. Preserve the journal and complete the original native login before recovering. {error}"))
                } else { error }
            })?,
            None => None,
        };
        payload.old_file_existed = post_stop.is_some();
        payload.original_token_b64 = archived
            .as_ref()
            .or(post_stop.as_ref())
            .map(|bytes| STANDARD.encode(bytes));
        require_native_layout(
            self.store.paths,
            self.runtime,
            self.layout,
            self.strict_billing,
        )?;
        if checked_cli(self.store.paths, self.layout)? != post_stop {
            return Err(CoreError::blocked(
                "The stopped AGY source changed during archive; no target was written",
            ));
        }
        if !self.runtime.list_proc_entries()?.is_empty() {
            return Err(CoreError::blocked(
                "A new AGY writer appeared before activating the target",
            ));
        }
        let verified = vault
            .slot(&payload.target_credential_id)
            .ok_or_else(|| CoreError::Internal("Verified AGY slot is missing".into()))?;
        require_switch_route(
            self.runtime,
            if self.strict_billing {
                UnixLayout::Unified
            } else {
                self.layout
            },
            &verified.token_payload,
            payload.was_running,
        )?;
        if let Some(reviewed) = reviewed {
            reviewed.require_target(verified)?;
            reviewed.require_app(self.store.paths, self.layout, self.strict_billing)?;
        }
        if let Some(plan) = &settings_plan {
            plan.require_original()?;
            plan.require_target(&verified.token_payload)?;
        }
        self.write_target(vault, &path, &payload)?;
        // Writing phase already durably contains exact desired owned settings.
        // Neither the service nor any native writer may run between the two.
        if let Some(plan) = settings_plan {
            let stopped_now = service_state(self.runtime);
            if stopped_now.running()
                || stopped_now.main_pid != 0
                || stopped_now.active_state == "unknown"
                || !self.runtime.list_proc_entries()?.is_empty()
            {
                return Err(CoreError::RecoveryRequired("AGY writer state changed before the billing settings write; preserve the token/settings transaction".into()));
            }
            let target_raw = encode_json(
                &vault
                    .slot(&payload.target_credential_id)
                    .ok_or_else(|| {
                        CoreError::RecoveryRequired("Selected AGY slot is unavailable".into())
                    })?
                    .token_payload,
            )?;
            if checked_cli(self.store.paths, self.layout)?.as_deref() != Some(target_raw.as_slice())
            {
                return Err(CoreError::RecoveryRequired(
                    "AGY target credential changed before the billing settings write".into(),
                ));
            }
            plan.apply(
                payload
                    .settings_route
                    .as_mut()
                    .ok_or_else(|| CoreError::Internal("Missing settings route journal".into()))?,
            )?;
            save(AgyTxPhase::Writing, &payload)?;
        }
        // Re-read the latest onboarding state right before changing it so only the
        // two owned keys change and the journal holds their pre-switch values.
        let app_storage = if self.layout == UnixLayout::Legacy && !self.strict_billing {
            let slot = vault
                .slot(&payload.target_credential_id)
                .ok_or_else(|| CoreError::Internal("Verified AGY slot is missing".into()))?;
            super::prepare_app_storage(self.store.paths, &slot.token_payload)?
        } else {
            None
        };
        if let Some(reviewed) = reviewed {
            let actual = app_storage
                .as_ref()
                .map(|update| {
                    encode_json(&(
                        update.previous_username.is_some(),
                        &update.previous_username,
                        update.previous_gcp_tos.is_some(),
                        &update.previous_gcp_tos,
                    ))
                })
                .transpose()?;
            if actual != reviewed.app_keys {
                return Err(reviewed_changed());
            }
        }
        if let Some(update) = &app_storage {
            update.record(&mut payload);
            save(AgyTxPhase::Writing, &payload)?;
            update.write()?;
        }

        save(AgyTxPhase::Starting, &payload)?;
        require_native_layout(
            self.store.paths,
            self.runtime,
            self.layout,
            self.strict_billing,
        )?;
        let slot = vault
            .slot(&payload.target_credential_id)
            .ok_or_else(|| CoreError::Internal("Verified AGY slot is missing".into()))?;
        let target_raw = encode_json(&slot.token_payload)?;
        if checked_cli(self.store.paths, self.layout)?.as_deref() != Some(target_raw.as_slice()) {
            return Err(CoreError::RecoveryRequired(
                "The written AGY target changed before restarting; preserve the native source"
                    .into(),
            ));
        }
        require_switch_route(
            self.runtime,
            if self.strict_billing {
                UnixLayout::Unified
            } else {
                self.layout
            },
            &slot.token_payload,
            payload.was_running,
        )?;
        if let Some(settings) = &payload.settings_route {
            settings.require_target_now(&self.store.paths.gemini_dir(), &slot.token_payload)?;
        }
        if payload.was_running {
            control_service(self.runtime, "start", &stopped)?;
        }
        require_native_layout(
            self.store.paths,
            self.runtime,
            self.layout,
            self.strict_billing,
        )?;
        let actual = checked_cli(self.store.paths, self.layout)?.ok_or_else(|| {
            CoreError::RecoveryRequired(
                "AGY removed the activated target file; preserve the transaction".into(),
            )
        })?;
        if actual != target_raw {
            // Same grant/access-token renewal is safe to record, but never
            // overwrite or refresh a distinct grant while the daemon is active.
            let actual_token = parse_cli_token(&actual)?;
            if refresh_hash(&actual_token) != refresh_hash(&slot.token_payload)
                || known_subject(vault, &actual, &actual_token).as_deref()
                    != Some(slot.account_sub.as_str())
                || !actual_token
                    .id_token_email
                    .eq_ignore_ascii_case(&slot.token_payload.id_token_email)
                || route_evidence_conflicts(&slot.token_payload, &actual_token)
            {
                return Err(CoreError::RecoveryRequired("AGY changed the activated grant after startup; preserve the transaction and native credentials".into()));
            }
            vault.active = Some(ActiveAgyRecord::new(slot, &actual_token, &actual));
            self.store.save(vault)?;
        }
        if let Some(settings) = &payload.settings_route {
            settings
                .require_target_now(&self.store.paths.gemini_dir(), &parse_cli_token(&actual)?)?;
        }
        remove_tx(data_dir)
    }

    fn write_target(
        &self,
        vault: &mut AgyVault,
        path: &Path,
        payload: &AgyTransactionPayload,
    ) -> Result<(), CoreError> {
        if path != self.store.paths.gemini_dir().join(self.layout.cli()) {
            return Err(CoreError::blocked(
                "AGY transaction target is not the exact checked native CLI path",
            ));
        }
        save_tx(
            &self.store.paths.data_dir,
            &self.store.crypto,
            journal_platform(self.layout, payload),
            AgyTxPhase::Writing,
            payload,
        )?;
        let slot = vault
            .slot(&payload.target_credential_id)
            .ok_or_else(|| CoreError::Internal("Verified AGY slot is missing".into()))?;
        let target_raw = encode_json(&slot.token_payload)?;
        let active = ActiveAgyRecord::new(slot, &slot.token_payload, &target_raw);
        atomic_write(path, &target_raw)?;
        if checked_cli(self.store.paths, self.layout)?.as_deref() != Some(target_raw.as_slice()) {
            return Err(CoreError::RecoveryRequired(
                "The AGY target bytes could not be confirmed at the selected native path".into(),
            ));
        }
        vault.active = Some(active);
        self.store.save(vault)
    }

    /// Archive the stopped daemon's credential before replacing the live file.
    /// A refreshed rollback snapshot is returned when the live refresh token was superseded.
    fn archive_original(
        &self,
        vault: &mut AgyVault,
        target: &SwitchTarget,
        pre_stop: Option<&[u8]>,
        raw: &[u8],
    ) -> Result<Option<Vec<u8>>, CoreError> {
        let target_slot = vault
            .slot(&target.id)
            .ok_or_else(|| CoreError::Internal("Verified AGY slot is missing".into()))?;
        let identify = |raw: &[u8], token: &AgyOAuthTokenFile| {
            vault.active_slot(raw, token).or_else(|| {
                target
                    .prior_refresh_hashes
                    .contains(&refresh_hash(token))
                    .then_some(target_slot)
            })
        };
        let before_token = pre_stop.and_then(|bytes| parse_cli_token(bytes).ok());
        let before = pre_stop
            .zip(before_token.as_ref())
            .and_then(|(bytes, token)| identify(bytes, token));
        let token = match parse_cli_token(raw) {
            Ok(token) => token,
            Err(_) if before.is_none() => return Ok(None),
            Err(error) => return Err(error),
        };
        let fingerprint = refresh_hash(&token);
        let current = identify(raw, &token);
        if current.is_some_and(|slot| slot.credential_id == target.id) {
            return (fingerprint != target_slot.refresh_hash)
                .then(|| encode_json(&target_slot.token_payload))
                .transpose();
        }
        let outgoing = current.or(before);
        let outgoing_id = outgoing.map(|slot| slot.credential_id.clone());
        let account = outgoing.and_then(|slot| {
            vault
                .accounts
                .iter()
                .find(|account| account.sub == slot.account_sub)
        });
        let expected = AgyIdentity {
            sub: account
                .map(|account| account.sub.clone())
                .or_else(|| {
                    (self.layout == UnixLayout::Unified)
                        .then(|| {
                            pre_stop
                                .zip(before_token.as_ref())
                                .and_then(|(raw, t)| known_subject(vault, raw, t))
                        })
                        .flatten()
                })
                .unwrap_or_default(),
            email: account
                .map(|account| account.email.clone())
                .or_else(|| {
                    (self.layout == UnixLayout::Unified)
                        .then(|| before_token.as_ref().map(|t| t.id_token_email.clone()))
                        .flatten()
                })
                .unwrap_or_else(|| token.id_token_email.clone()),
        };
        let pending_key = vault.pending_source(&fingerprint);
        let (token, sub) = if current.is_some()
            && !expected.sub.is_empty()
            && !expected.sub.starts_with("unverified:")
        {
            (token, expected.sub)
        } else {
            // A new fingerprint can be an exit-time rotation or a manual login.
            // Verify it before associating it with a slot.
            match self.store.verify_in_isolated_dir(
                vault,
                token,
                None,
                &expected,
                self.runner,
                self.userinfo,
            ) {
                Ok((token, identity)) => (token, identity.sub),
                Err(CoreError::CredentialInvalid(_))
                    if pre_stop == Some(raw)
                        && self.layout == UnixLayout::Legacy
                        && !self.strict_billing =>
                {
                    return Ok(None)
                }
                Err(error) => return Err(error),
            }
        };
        let outgoing_id = outgoing_id
            .as_deref()
            .filter(|id| vault.slot(id).is_some_and(|slot| slot.account_sub == sub));
        let new_hash = refresh_hash(&token);
        let replacement = (new_hash != fingerprint)
            .then(|| encode_json(&token))
            .transpose()?;
        let id = vault.archive_outgoing_slot(&sub, outgoing_id, token)?;
        if vault
            .slot(&id)
            .is_some_and(|slot| slot.refresh_hash == new_hash)
        {
            vault.pending_refresh.remove(&pending_key);
        }
        self.store.save(vault)?;
        Ok(replacement)
    }
}

fn recovery_failed(store: &AgyStore<'_>, error: CoreError) -> CoreError {
    let message = format!("AGY recovery is incomplete. {error}");
    match mark_tx_recovery_required(&store.paths.data_dir) {
        Ok(()) => CoreError::RecoveryRequired(message),
        Err(mark_error) => CoreError::RecoveryRequired(format!(
            "{message}\nCould not mark the recovery journal. {mark_error}"
        )),
    }
}

fn recover_locked(
    store: &AgyStore<'_>,
    runtime: &dyn LinuxRuntime,
) -> Result<Option<AgyTransactionPayload>, CoreError> {
    let record = read_tx(&store.paths.data_dir).map_err(|error| recovery_failed(store, error))?;
    let Some(record) = record else {
        return Ok(None);
    };
    let settings_header = matches!(
        record.platform.as_str(),
        "linux-settings-v1-legacy" | "linux-settings-v1-unified"
    );
    let layout = match record.platform.as_str() {
        "linux" | "linux-settings-v1-legacy" => UnixLayout::Legacy,
        "linux-unified" | "linux-settings-v1-unified" => UnixLayout::Unified,
        _ => {
            return Err(CoreError::RecoveryRequired(
                "Recover the AGY transaction on the platform where it was created".into(),
            ))
        }
    };
    (|| {
        let (observed,modern)=native_layout(store.paths,runtime)?;
        if observed != layout {return Err(CoreError::RecoveryRequired("Observed AGY layout differs from the transaction journal; preserve the current login and original evidence".into()));}
        let _=checked_cli(store.paths,layout)?;
        let mut payload = record.payload(&store.crypto)?;
        if settings_header!=payload.settings_route.is_some(){
            return Err(CoreError::RecoveryRequired("The AGY journal header does not match its billing settings transaction; preserve both sources".into()));
        }
        if !modern && payload.settings_route.is_some() {
            return Err(CoreError::RecoveryRequired("A modern billing settings journal cannot be recovered using an older native AGY version. Preserve the exact transaction.".into()));
        }
        if modern && (payload.app_storage_existed || payload.original_app_storage_b64.is_some() || payload.app_storage_prev_username.is_some() || payload.app_storage_prev_gcp_tos.is_some() || payload.app_storage_written_username.is_some() || payload.app_storage_written_gcp_tos.is_some()) {
            return Err(CoreError::RecoveryRequired("A modern AGY journal unexpectedly owns legacy Desktop app-storage keys; preserve it without modifying unrelated app data".into()));
        }
        if modern && payload.settings_route.is_none() {
            // Historical unified transactions had no settings ownership data.
            // Only an old same-route recovery which requires *zero* settings
            // writes can be verified now. Legacy historical journals still
            // have ambiguous desktop/app ownership and remain fenced.
            if layout!=UnixLayout::Unified {
                return Err(CoreError::RecoveryRequired("AGY 1.6.4 historical legacy journal lacks verified billing/settings recovery scope; preserve it without overwriting native credentials".into()));
            }
            let original=payload.original_token_b64.as_ref().and_then(|v|STANDARD.decode(v).ok()).ok_or_else(||CoreError::RecoveryRequired("Missing historical AGY credential snapshot".into()))?;
            let original=parse_cli_token(&original)?;
            let vault=store.load()?;
            let target=&vault.slot(&payload.target_credential_id).ok_or_else(||CoreError::RecoveryRequired("Historical AGY target is unavailable".into()))?.token_payload;
            let plan=super::settings_route::Plan::prepare(&store.paths.gemini_dir(),&original)?;
            plan.require_target(target)?;
            if !plan.is_noop() {return Err(CoreError::RecoveryRequired("Historical AGY journal would require an unjournaled settings change; preserve both files".into()));}
            plan.require_original()?;
            // The no-op observation is held in memory; no historical settings
            // ownership is invented on disk.
            payload.settings_route=Some(plan.record());
        }
        if let Some(settings)=&payload.settings_route {settings.review_rollback(&store.paths.gemini_dir())?;}
        if layout == UnixLayout::Legacy && record.phase == AgyTxPhase::Stopping && record.recovery_required {
            let original=if payload.old_file_existed {
                Some(payload.original_token_b64.as_ref().and_then(|value|STANDARD.decode(value).ok())
                    .ok_or_else(||CoreError::RecoveryRequired("Invalid original AGY token snapshot".into()))?)
            } else { None };
            if checked_cli(store.paths,layout)? != original {
                return Err(CoreError::RecoveryRequired("The original legacy AGY login still does not match the reviewed recovery snapshot. Preserve the journal and current login; no native credential was overwritten or service restarted".into()));
            }
        }
        if layout==UnixLayout::Unified && (payload.original_jetski_b64.is_some() || payload.original_cred_b64.is_some() || payload.app_storage_existed || payload.original_app_storage_b64.is_some()) {
            return Err(CoreError::RecoveryRequired("The unified CLI-only transaction names unsupported credential or app storage sources".into()));
        }
        if layout == UnixLayout::Unified && record.phase == AgyTxPhase::Stopping && record.recovery_required {
            let original = payload.original_token_b64.as_ref().and_then(|value| STANDARD.decode(value).ok());
            if checked_cli(store.paths, layout)? == original {
                return Err(CoreError::RecoveryRequired("The stopped AGY credential has not been re-confirmed after an uncertain transaction. Complete the same native login locally and retry recovery; the old grant and journal were preserved".into()));
            }
        }
        rollback(store, runtime, layout,modern, record.phase, &mut payload)?;
        remove_tx(&store.paths.data_dir)?;
        Ok(Some(payload))
    })()
    .map_err(|error| recovery_failed(store, error))
}

fn rollback(
    store: &AgyStore<'_>,
    runtime: &dyn LinuxRuntime,
    layout: UnixLayout,
    strict_billing: bool,
    phase: AgyTxPhase,
    payload: &mut AgyTransactionPayload,
) -> Result<(), CoreError> {
    if let Some(settings) = &payload.settings_route {
        settings.review_rollback(&store.paths.gemini_dir())?;
    }
    let mut state = service_state(runtime);
    if state.active_state == "unknown" || state.transitioning() {
        return Err(CoreError::blocked(
            "The AGY user service state could not be confirmed for recovery",
        ));
    }
    if strict_billing || layout == UnixLayout::Unified {
        if runtime.adc_mode_present() {
            return Err(CoreError::blocked("AGY_ADC_AUTH is present; resolve the provider login mode before recovering the unified transaction"));
        }
        let original = payload
            .original_token_b64
            .as_ref()
            .and_then(|value| STANDARD.decode(value).ok())
            .ok_or_else(|| {
                CoreError::RecoveryRequired(
                    "The unified transaction has no validated original CLI snapshot".into(),
                )
            })?;
        let token = parse_cli_token(&original)?;
        if payload.was_running {
            require_switch_route(runtime, UnixLayout::Unified, &token, true)?;
        }
        if phase == AgyTxPhase::Stopping {
            let observed=checked_cli(store.paths,layout)?.ok_or_else(||CoreError::RecoveryRequired("The original unified source disappeared while stopping; preserve the transaction".into()))?;
            let vault = store.load()?;
            require_same_unified_source(&vault, &original, &observed)?;
            let observed_token = parse_cli_token(&observed)?;
            let hash = refresh_hash(&observed_token);
            if vault
                .pending_refresh
                .get(&hash)
                .is_some_and(|pending| refresh_hash(pending) != hash)
            {
                return Err(CoreError::RecoveryRequired("The stopped AGY grant has a pending replacement. Preserve the native credential and journal; the daemon was not restarted with the potentially superseded grant".into()));
            }
        }
    }
    if phase != AgyTxPhase::Stopping {
        let original = if payload.old_file_existed {
            Some(
                payload
                    .original_token_b64
                    .as_ref()
                    .and_then(|value| STANDARD.decode(value).ok())
                    .ok_or_else(|| {
                        CoreError::RecoveryRequired("Invalid AGY token snapshot".into())
                    })?,
            )
        } else {
            None
        };
        let vault = store.load()?;
        let target = vault
            .slot(&payload.target_credential_id)
            .map(|slot| encode_json(&slot.token_payload))
            .transpose()?;
        let observed = checked_cli(store.paths, layout)?;
        if observed != original
            && !target
                .as_ref()
                .is_some_and(|bytes| observed.as_ref() == Some(bytes))
        {
            return Err(CoreError::RecoveryRequired("The native AGY token no longer matches the journal's previous or target credential; preserve both, no token was overwritten".into()));
        }
        let processes = runtime.list_proc_entries()?;
        if processes.iter().any(|process| !state.is_daemon(process)) {
            return Err(CoreError::blocked(
                "Close the external AGY processes before recovering the shared credential",
            ));
        }
        let daemon_running = processes.iter().any(|process| state.is_daemon(process));
        if state.running() || state.main_pid != 0 || payload.was_running || daemon_running {
            state = control_service(runtime, "stop", &state)?;
        } else if state.active_state == "unknown" {
            return Err(CoreError::blocked(
                "AGY service state could not be confirmed for rollback",
            ));
        }
        require_native_layout(store.paths, runtime, layout, strict_billing)?;
        if checked_cli(store.paths, layout)? != observed || !runtime.list_proc_entries()?.is_empty()
        {
            return Err(CoreError::RecoveryRequired("The native AGY credential or writer changed during recovery; no token was overwritten".into()));
        }
        if let Some(settings) = payload.settings_route.as_mut() {
            let changed = settings.restore(&store.paths.gemini_dir())?;
            if changed {
                save_tx(
                    &store.paths.data_dir,
                    &store.crypto,
                    journal_platform(layout, payload),
                    phase,
                    payload,
                )?;
            }
        }
        let path = store.paths.gemini_dir().join(layout.cli());
        if let Some(bytes) = &original {
            atomic_write(&path, bytes)?;
        } else {
            match remove_file(&path) {
                Err(CoreError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {}
                result => result?,
            }
        }
        if checked_cli(store.paths, layout)? != original {
            return Err(CoreError::RecoveryRequired(
                "The original AGY credential bytes could not be confirmed during rollback".into(),
            ));
        }
        let mut vault = store.load()?;
        vault.active.clone_from(&payload.previous_active);
        store.save(&vault)?;
        if layout == UnixLayout::Legacy && !strict_billing {
            super::restore_app_storage(store.paths, payload)?;
        }
    }
    if payload.was_running && state.active_state != "active" {
        require_native_layout(store.paths, runtime, layout, strict_billing)?;
        if !runtime.list_proc_entries()?.is_empty() {
            return Err(CoreError::blocked(
                "AGY writers are present; the previous daemon was not restarted",
            ));
        }
        if strict_billing || layout == UnixLayout::Unified {
            let bytes = checked_cli(store.paths, layout)?.ok_or_else(|| {
                CoreError::RecoveryRequired(
                    "The original unified credential is unavailable; daemon was not restarted"
                        .into(),
                )
            })?;
            require_switch_route(
                runtime,
                UnixLayout::Unified,
                &parse_cli_token(&bytes)?,
                true,
            )?;
        }
        if let Some(settings) = &payload.settings_route {
            settings.require_restored(&store.paths.gemini_dir())?;
        }
        control_service(runtime, "start", &state)?;
    }
    if let Some(settings) = &payload.settings_route {
        settings.require_restored(&store.paths.gemini_dir())?;
    }
    Ok(())
}

pub fn recover_with(paths: &Paths, runtime: &dyn LinuxRuntime) -> Result<RecoverData, CoreError> {
    recover_with_impl(paths, runtime, None)
}

fn recover_with_impl(
    paths: &Paths,
    runtime: &dyn LinuxRuntime,
    review_binding: Option<&str>,
) -> Result<RecoverData, CoreError> {
    #[cfg(target_os = "linux")]
    if hub_alias::observe(&paths.gemini_dir())?.is_some() {
        return Err(CoreError::RecoveryRequired("A Linux AGY CLI Hub alias layout is now present. Preserve the original journal, links and service; this CLI-only recovery cannot safely mutate the Hub.".into()));
    }
    let store = AgyStore::new(paths);
    let _lock = store.lock()?;
    let native = native_lease(paths, SharedNativeScope::Linux, true)?;
    native.require_recovery_scope()?;
    // Validate review evidence inside both locks before any journal decoding,
    // layout probe, process/service operation or credential read/write.
    if let Some(binding) = review_binding {
        crate::app::recovery_inspect::verify_review_binding(
            &paths.data_dir,
            AccountProvider::Agy,
            &native,
            binding,
        )?;
    }
    let had_coordination = native.has_pending()?;
    let payload = if had_coordination {
        recover_locked(&store, runtime)?
    } else {
        // Pre-fence Linux payloads contain no original native path identity.
        // Never manufacture one from the current HOME/service configuration.
        // In the unfenced case, do not enter the native recovery routine at all.
        if let Some(record) = read_tx(&paths.data_dir)? {
            let message = if matches!(record.platform.as_str(), "linux" | "linux-unified") {
                "The pending Linux AGY journal does not prove its original native resource scope. Preserve the journal and current login; automatic recovery cannot safely overwrite credentials. Inspect the original environment locally"
            } else {
                "Recover the AGY transaction on the platform where it was created"
            };
            return Err(CoreError::RecoveryRequired(message.into()));
        }
        None
    };
    clear_native_pending(paths, &native)?;
    let recovered = payload.is_some();
    Ok(RecoverData {
        provider: AccountProvider::Agy,
        recovered,
        status: if recovered { "recovered" } else { "clean" }.into(),
        message: if recovered {
            "Restored the previous AGY login and service state"
        } else if had_coordination {
            "No AGY transaction journal remains; cleared this profile's native coordination record. Verify the current service/login state; no native credential was overwritten"
        }else {
            "No AGY transaction to recover"
        }
        .into(),
        details: payload.map(|payload| json!({ "interrupted_pids": payload.interrupted_pids })),
    })
}

fn workspace_matches(workspace: &str, cwd: &Path) -> bool {
    fn parts(path: &str) -> Option<Vec<&str>> {
        let mut parts = Vec::new();
        for part in path.strip_prefix('/')?.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                _ => parts.push(part),
            }
        }
        Some(parts)
    }

    fn file_path(uri: &str) -> Option<String> {
        let url = Url::parse(uri).ok()?;
        if url.host_str().is_some_and(|host| host != "localhost") {
            return None;
        }
        let mut input = url.path().as_bytes().iter().copied();
        let mut decoded = Vec::new();
        while let Some(byte) = input.next() {
            decoded.push(if byte == b'%' {
                let hi = char::from(input.next()?).to_digit(16)?;
                let lo = char::from(input.next()?).to_digit(16)?;
                ((hi << 4) | lo) as u8
            } else {
                byte
            });
        }
        String::from_utf8(decoded).ok()
    }

    let Some(cwd) = cwd.to_str().and_then(parts) else {
        return false;
    };
    let matches = |path: &str| {
        if path.starts_with("file://") {
            file_path(path).as_deref().and_then(parts).as_ref() == Some(&cwd)
        } else {
            parts(path).as_ref() == Some(&cwd)
        }
    };
    match serde_json::from_str::<serde_json::Value>(workspace) {
        Ok(serde_json::Value::String(path)) => matches(&path),
        Ok(serde_json::Value::Array(paths)) => paths.iter().filter_map(|p| p.as_str()).any(matches),
        Ok(_) => false,
        Err(_) => workspace.lines().any(matches),
    }
}

#[cfg(any(unix, test))]
fn interactive_prompt(text: &str) -> bool {
    let line = text.trim_end().to_ascii_lowercase();
    if [
        "[sudo]",
        "polkit",
        "pkexec",
        "authentication required",
        "authentication is required",
        "authentication needed",
        "authentication is needed",
        "(y/n)",
        "[y/n]",
        "(yes/no)",
        "[yes/no]",
        "(y)",
        "(yes)",
        "press any key",
        "press enter",
        "do you want to",
        "are you sure",
        "would you like to",
    ]
    .iter()
    .any(|prompt| line.contains(prompt))
    {
        return true;
    }
    ["continue?", "proceed?", "confirm?"]
        .iter()
        .any(|prompt| line.ends_with(prompt))
        || (line.contains("sudo") && (line.contains("password") || line.contains("passphrase")))
        || (line.ends_with(':')
            && ["password", "passphrase"].iter().any(|prompt| {
                line.rsplit_once(prompt).is_some_and(|(_, suffix)| {
                    suffix.len() <= 81 && !suffix.trim_end_matches(':').contains(':')
                })
            }))
}

#[cfg(any(unix, test))]
#[derive(Default)]
struct UpdateTail {
    lines: std::collections::VecDeque<String>,
    pending: [Vec<u8>; 2],
    truncated: [bool; 2],
}

#[cfg(any(unix, test))]
impl UpdateTail {
    fn record(&mut self, line: String) {
        if !line.is_empty() {
            if self.lines.len() == 200 {
                self.lines.pop_front();
            }
            self.lines.push_back(line);
        }
    }

    fn read(&mut self, stream: usize, bytes: &[u8]) -> bool {
        const MAX_LINE: usize = 4000;
        let mut line = std::mem::take(&mut self.pending[stream]);
        for part in bytes.split_inclusive(|byte| matches!(byte, b'\r' | b'\n')) {
            let ended = part.ends_with(b"\r") || part.ends_with(b"\n");
            line.extend_from_slice(if ended { &part[..part.len() - 1] } else { part });
            let text = String::from_utf8_lossy(&line);
            let prompt = interactive_prompt(&text);
            let truncated = &mut self.truncated[stream];
            if ended || prompt {
                let was_truncated = std::mem::take(truncated);
                if !was_truncated {
                    self.record(redact_text(&text, &[]).chars().take(MAX_LINE).collect());
                }
                line.clear();
                if prompt {
                    return false;
                }
            } else if line.len() > MAX_LINE {
                if !std::mem::replace(truncated, true) {
                    self.record(redact_text(&text, &[]).chars().take(MAX_LINE).collect());
                }
                // Keep scanning the tail of an oversized line for a split prompt.
                line.drain(..line.len() - MAX_LINE);
            }
        }
        self.pending[stream] = line;
        true
    }

    fn finish(mut self) -> Vec<String> {
        for (line, truncated) in std::mem::take(&mut self.pending)
            .into_iter()
            .zip(self.truncated)
        {
            if !truncated {
                self.record(redact_text(&String::from_utf8_lossy(&line), &[]));
            }
        }
        self.lines.into()
    }
}

#[cfg(unix)]
mod native {
    use std::{
        os::unix::process::CommandExt,
        process::{Command, Stdio},
        sync::mpsc::{self, RecvTimeoutError},
        thread,
        time::Instant,
    };

    use super::*;
    use crate::{
        agy::slots::{GoogleUserInfo, NativeAgyRunner},
        process::{background, find_program, stop_tree},
    };

    pub struct RealLinuxRuntime {
        started: Instant,
    }

    impl Default for RealLinuxRuntime {
        fn default() -> Self {
            Self {
                started: Instant::now(),
            }
        }
    }

    enum StreamExit {
        Exited(i32),
        Aborted(UpdateAbort),
    }

    fn command(program: &Path, args: &[&str], env_overrides: &[(&str, Option<&str>)]) -> Command {
        let mut command = Command::new(program);
        command.args(args).env("LC_ALL", "C");
        for (name, value) in env_overrides {
            if let Some(value) = value {
                command.env(name, value);
            } else {
                command.env_remove(name);
            }
        }
        command
    }

    fn read_chunks(
        mut pipe: impl Read + Send + 'static,
        stream: usize,
        sender: mpsc::SyncSender<io::Result<(usize, Vec<u8>)>>,
    ) {
        thread::spawn(move || {
            let mut buffer = [0; 8192];
            loop {
                let result = match pipe.read(&mut buffer) {
                    Ok(0) => return,
                    Ok(n) => Ok((stream, buffer[..n].to_vec())),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => {
                        let _ = sender.send(Err(error));
                        return;
                    }
                };
                if sender.send(result).is_err() {
                    return;
                }
            }
        });
    }

    fn run_streaming(
        command: &mut Command,
        timeout_secs: u64,
        mut read: impl FnMut(usize, &[u8]) -> Result<bool, CoreError>,
    ) -> Result<StreamExit, CoreError> {
        let start = Instant::now();
        let timeout = Duration::from_secs(timeout_secs);
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let (sender, receiver) = mpsc::sync_channel(8);
        read_chunks(
            child.stdout.take().expect("piped stdout"),
            0,
            sender.clone(),
        );
        read_chunks(child.stderr.take().expect("piped stderr"), 1, sender);
        let result = (|| {
            loop {
                let remaining = timeout.saturating_sub(start.elapsed());
                if remaining.is_zero() {
                    return Ok(StreamExit::Aborted(UpdateAbort::Timeout));
                }
                match receiver.recv_timeout(remaining) {
                    Ok(chunk) => {
                        let (stream, bytes) = chunk?;
                        if !read(stream, &bytes)? {
                            return Ok(StreamExit::Aborted(UpdateAbort::Interactive));
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        return Ok(StreamExit::Aborted(UpdateAbort::Timeout));
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
            loop {
                if let Some(status) = child.try_wait()? {
                    return Ok(StreamExit::Exited(status.code().unwrap_or(-1)));
                }
                let remaining = timeout.saturating_sub(start.elapsed());
                if remaining.is_zero() {
                    return Ok(StreamExit::Aborted(UpdateAbort::Timeout));
                }
                thread::sleep(remaining.min(Duration::from_millis(10)));
            }
        })();
        drop(receiver);
        if !matches!(result, Ok(StreamExit::Exited(_))) {
            stop_tree(&mut child).map_err(|error| CoreError::CommandFailed(format!(
                "Could not confirm that this AGY command stopped: {error}. Check the original command before running it again."
            )))?;
        }
        result
    }

    impl LinuxRuntime for RealLinuxRuntime {
        fn run_command(
            &self,
            program: &Path,
            args: &[&str],
            env_overrides: &[(&str, Option<&str>)],
            timeout_secs: u64,
        ) -> Result<CommandOutput, CoreError> {
            let mut output = [Vec::new(), Vec::new()];
            let mut command = command(program, args, env_overrides);
            background(&mut command);
            let exit = run_streaming(&mut command, timeout_secs, |stream, bytes| {
                if output[stream].len() + bytes.len() > 4 * 1024 * 1024 {
                    return Err(CoreError::CommandFailed(
                        "AGY command output exceeds 4 MiB".into(),
                    ));
                }
                output[stream].extend_from_slice(bytes);
                Ok(true)
            })?;
            match exit {
                StreamExit::Exited(code) => Ok((
                    code,
                    String::from_utf8_lossy(&output[0]).into_owned(),
                    String::from_utf8_lossy(&output[1]).into_owned(),
                )),
                StreamExit::Aborted(_) => {
                    Err(CoreError::CommandFailed("AGY command timed out".into()))
                }
            }
        }

        fn run_update(&self, binary: &Path, timeout_secs: u64) -> Result<UpdateOutcome, CoreError> {
            let mut tail = UpdateTail::default();
            let mut command = command(
                binary,
                &["update"],
                &[
                    ("CI", Some("1")),
                    ("TERM", Some("dumb")),
                    ("DEBIAN_FRONTEND", Some("noninteractive")),
                    ("GIT_TERMINAL_PROMPT", Some("0")),
                    ("PAGER", Some("cat")),
                    ("SSH_ASKPASS", None),
                    ("SUDO_ASKPASS", None),
                ],
            );
            // Detach from the controlling terminal so helpers cannot prompt on /dev/tty.
            unsafe {
                command.pre_exec(|| {
                    if libc::setsid() == -1 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(())
                    }
                });
            }
            let exit = run_streaming(&mut command, timeout_secs, |stream, bytes| {
                Ok(tail.read(stream, bytes))
            })?;
            let (exit_code, abort) = match exit {
                StreamExit::Exited(code) => (Some(code), None),
                StreamExit::Aborted(reason) => (None, Some(reason)),
            };
            Ok(UpdateOutcome {
                exit_code,
                lines: tail.finish(),
                abort,
            })
        }

        fn agy_path(&self) -> Result<PathBuf, CoreError> {
            find_program(Path::new("agy")).ok_or_else(|| {
                CoreError::CommandFailed("Could not locate the agy executable".into())
            })
        }

        fn list_proc_entries(&self) -> Result<Vec<ProcProcess>, CoreError> {
            let mut names = Vec::new();
            if let Ok(binary) = self.agy_path() {
                let canonical = binary.canonicalize().unwrap_or_else(|_| binary.clone());
                names.extend(
                    [binary, canonical]
                        .iter()
                        .filter_map(|path| path.file_name()?.to_str().map(str::to_owned)),
                );
            }
            // geteuid has no pointer arguments or failure mode.
            let uid = unsafe { libc::geteuid() };
            scan_proc_dir(Path::new("/proc"), Some(uid), &names, 0)
        }

        fn reviewed_executable(&self) -> Result<ReviewedExecutable, CoreError> {
            use std::os::unix::fs::MetadataExt;
            let path = self.agy_path()?.canonicalize()?;
            let mut file = File::open(&path)?;
            let before = file.metadata()?;
            if !before.is_file() {
                return Err(reviewed_changed());
            }
            let version = |m: &fs::Metadata| {
                (
                    m.dev(),
                    m.ino(),
                    m.len(),
                    m.mtime(),
                    m.mtime_nsec(),
                    m.ctime(),
                    m.ctime_nsec(),
                )
            };
            let mut h = Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            if version(&file.metadata()?) != version(&before)
                || version(&fs::metadata(&path)?) != version(&before)
                || self.agy_path()?.canonicalize()? != path
            {
                return Err(reviewed_changed());
            }
            Ok(ReviewedExecutable {
                path,
                digest: h.finalize().into(),
                device: before.dev(),
                inode: before.ino(),
            })
        }

        fn reviewed_proc_entries(
            &self,
            image: &ReviewedExecutable,
        ) -> Result<Vec<ProcProcess>, CoreError> {
            let binary = self.agy_path()?;
            let canonical = binary.canonicalize()?;
            let names: Vec<_> = [binary, canonical]
                .iter()
                .filter_map(|p| p.file_name()?.to_str().map(str::to_owned))
                .collect();
            let uid = unsafe { libc::geteuid() };
            let processes = scan_proc_dir_checked(Path::new("/proc"), uid, &names, 0)?;
            require_reviewed_external_images(Path::new("/proc"), &processes, image)?;
            Ok(processes)
        }

        fn signal_confirmed(
            &self,
            process: &ProcProcess,
            force: bool,
            image: &ReviewedExecutable,
        ) -> Result<(), CoreError> {
            #[cfg(target_os = "linux")]
            {
                use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
                let pid = i32::try_from(process.pid)
                    .ok()
                    .filter(|pid| *pid > 1)
                    .ok_or_else(reviewed_changed)?;
                if process.daemon {
                    return Err(reviewed_changed());
                }
                // Bind the numeric PID before re-reading its start time,
                // effective UID, image classification and daemon role.
                let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
                if fd == -1 {
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() == Some(libc::ESRCH) {
                        return Ok(());
                    }
                    // Unsupported kernels and permission failures are never
                    // delegated to the unbound legacy kill(PID) path.
                    return Err(CoreError::blocked(format!(
                        "Cannot safely open the confirmed AGY process handle: {e}"
                    )));
                }
                let handle = unsafe { OwnedFd::from_raw_fd(fd as i32) };
                let path = PathBuf::from(format!("/proc/{pid}"));
                let binary = self.agy_path()?;
                let canonical = binary.canonicalize()?;
                let names: Vec<_> = [binary, canonical]
                    .iter()
                    .filter_map(|p| p.file_name()?.to_str().map(str::to_owned))
                    .collect();
                let state = service_state(self);
                if state.active_state == "unknown" {
                    return Err(reviewed_changed());
                }
                let current = observe_proc_checked(
                    &path,
                    process.pid,
                    unsafe { libc::geteuid() },
                    &names,
                    state.main_pid,
                )?;
                match current {
                    Some(ref now) if same_process(now, process) && !state.is_daemon(now) => {}
                    None if no_longer_live(&path) => return Ok(()),
                    _ => return Err(reviewed_changed()),
                }
                // The handle is still held. A matching argv/comm or PID is
                // insufficient: proc/exe must be the reviewed binary object.
                if !exact_reviewed_image(&path, image)? {
                    return Err(reviewed_changed());
                }
                let signal = if force { libc::SIGKILL } else { libc::SIGTERM };
                let result = unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        handle.as_raw_fd(),
                        signal,
                        std::ptr::null::<libc::siginfo_t>(),
                        0u32,
                    )
                };
                if result != 0 {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error() != Some(libc::ESRCH) {
                        return Err(error.into());
                    }
                }
                Ok(())
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (process, force, image);
                Err(CoreError::blocked(
                    "Exact process-handle termination is unavailable on this platform",
                ))
            }
        }

        fn signal_process(&self, pid: u32, force: bool) -> Result<(), CoreError> {
            let pid = i32::try_from(pid)
                .ok()
                .filter(|pid| *pid > 1)
                .ok_or_else(|| CoreError::InvalidArgs("Invalid external AGY PID".into()))?;
            let signal = if force { libc::SIGKILL } else { libc::SIGTERM };
            // A positive PID targets a single process.
            if unsafe { libc::kill(pid, signal) } == -1 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error.into());
                }
            }
            Ok(())
        }

        fn sleep(&self, duration: Duration) {
            thread::sleep(duration);
        }

        fn now_millis(&self) -> u64 {
            self.started.elapsed().as_millis() as u64
        }
        fn adc_mode_present(&self) -> bool {
            std::env::var_os("AGY_ADC_AUTH").is_some()
        }
    }

    impl AgyCliRunner for RealLinuxRuntime {
        fn unix_layout(&self, paths: &Paths) -> Result<UnixLayout, CoreError> {
            NativeAgyRunner {
                binary: &self.agy_path()?,
            }
            .unix_layout(paths)
        }
        fn refresh(&self, gemini_dir: &Path) -> Result<(), CoreError> {
            NativeAgyRunner {
                binary: &self.agy_path()?,
            }
            .refresh(gemini_dir)
        }

        fn login(&self, gemini_dir: &Path, json: bool) -> Result<(), CoreError> {
            NativeAgyRunner {
                binary: &self.agy_path()?,
            }
            .login(gemini_dir, json)
        }
    }

    pub fn switch(
        paths: &Paths,
        alias: &str,
        force_stop_external: bool,
        dry_run: bool,
    ) -> Result<SwitchData, CoreError> {
        switch_checked(
            paths,
            alias,
            SwitchOptions {
                force_stop_external,
                dry_run,
                expected: None,
            },
        )
    }

    pub(in crate::agy) fn switch_checked(
        paths: &Paths,
        alias: &str,
        options: SwitchOptions<'_>,
    ) -> Result<SwitchData, CoreError> {
        let runtime = RealLinuxRuntime::default();
        switch_with_options(paths, alias, options, &runtime, &runtime, &GoogleUserInfo)
    }

    pub(in crate::agy) fn switch_intent(
        paths: &Paths,
        check: &mut AgyIntentCheck<'_>,
    ) -> Result<SwitchData, CoreError> {
        let runtime = RealLinuxRuntime::default();
        // The runner is pinned to the path; the provider guard obtains and
        // compares the actual path+image evidence again before observation.
        let binary = runtime.agy_path()?.canonicalize()?;
        let runner = NativeAgyRunner { binary: &binary };
        switch_reviewed_with(paths, check, &runtime, &runner, &GoogleUserInfo, &binary)
    }
    pub fn recover(paths: &Paths) -> Result<RecoverData, CoreError> {
        recover_with(paths, &RealLinuxRuntime::default())
    }

    pub(in crate::agy) fn recover_reviewed(
        paths: &Paths,
        binding: &str,
    ) -> Result<RecoverData, CoreError> {
        recover_with_impl(paths, &RealLinuxRuntime::default(), Some(binding))
    }
    pub fn service(
        paths: &Paths,
        action: ServiceAction,
        lines: Option<usize>,
    ) -> Result<ServiceData, CoreError> {
        service_with(paths, action, lines, &RealLinuxRuntime::default())
    }

    pub fn process_health(_paths: &Paths) -> Vec<ProcessHealth> {
        process_health_with(&RealLinuxRuntime::default())
    }

    pub(crate) fn health() -> (Vec<ProcessHealth>, Option<ServiceHealth>) {
        health_with(&RealLinuxRuntime::default())
    }

    pub(crate) fn health_independent() -> (Vec<ProcessHealth>, Option<ServiceHealth>) {
        let runtime = RealLinuxRuntime::default();
        let state = service_state(&runtime);
        let mut names = Vec::new();
        if let Ok(binary) = runtime.agy_path() {
            let canonical = binary.canonicalize().unwrap_or_else(|_| binary.clone());
            names.extend(
                [binary, canonical]
                    .iter()
                    .filter_map(|path| path.file_name()?.to_str().map(str::to_owned)),
            );
        }
        // This is path discovery and /proc metadata only, not an AGY invocation.
        let uid = unsafe { libc::geteuid() };
        health_from_processes(
            &state,
            scan_proc_dir_checked(Path::new("/proc"), uid, &names, state.main_pid),
        )
    }
}

#[cfg(unix)]
pub(crate) use native::{health, health_independent};
#[cfg(unix)]
pub use native::{process_health, recover, service, switch, RealLinuxRuntime};
#[cfg(unix)]
pub(super) use native::{recover_reviewed, switch_checked, switch_intent};

#[cfg(test)]
mod tests;

#[cfg(test)]
#[test]
fn reported_164_native_layout_is_observed_not_inferred_from_version() {
    for layout in [UnixLayout::Legacy, UnixLayout::Unified] {
        assert_eq!(
            choose_observed_cli_layout("1.6.4", Some(layout), true).unwrap(),
            layout
        );
    }
    assert!(choose_observed_cli_layout("1.6.4", None, false).is_err());
    assert!(choose_observed_cli_layout("1.6.4", Some(UnixLayout::Legacy), false).is_err());
    assert!(choose_observed_cli_layout("1.5.27", Some(UnixLayout::Unified), true).is_err());
    assert!(choose_observed_cli_layout("1.6.5", Some(UnixLayout::Unified), true).is_err());
}
