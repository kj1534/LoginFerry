//! Linux AGY service and switch integration.

use std::{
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
use url::Url;

use crate::{
    journal::home_string,
    paths::Paths,
    redact::redact_text,
    vault::{atomic_write, encode_json, read_bytes, remove_file},
    CoreError,
};

use super::{
    mark_tx_recovery_required, read_tx, remove_tx, save_tx,
    slots::{
        parse_cli_token, refresh_hash, ActiveAgyRecord, AgyCliRunner, AgyIdentity,
        AgyOAuthTokenFile, AgyStore, AgyVault, UserInfoClient, TOKEN_PATH,
    },
    AgyTransactionPayload, AgyTxPhase, SwitchOptions,
};

const SERVICE: &str = "antigravity-cli-daemon.service";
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
    fn sleep(&self, duration: Duration);
    fn now_millis(&self) -> u64;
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

#[derive(Debug, Clone, Serialize)]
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
    let (code, stdout, stderr) = match runtime.run_command(
        Path::new("systemctl"),
        &[
            "--user",
            "show",
            SERVICE,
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
}

fn activity(paths: &Paths, runtime: &dyn LinuxRuntime, service: &ServiceState) -> Activity {
    let mut result = Activity {
        state: ActivityState::Unknown,
        daemon_running: service.running() || service.main_pid != 0,
        external: Vec::new(),
    };
    let Ok(processes) = runtime.list_proc_entries() else {
        return result;
    };
    for process in processes {
        if service.is_daemon(&process) {
            result.daemon_running = true;
        } else {
            result.external.push(process);
        }
    }
    if service.active_state == "unknown" {
        return result;
    }
    if !result.daemon_running && result.external.is_empty() {
        result.state = ActivityState::NoActiveInstances;
    } else if let Some(state) =
        read_activity(&paths.gemini_dir().join(DB_PATH), &mut result.external)
    {
        result.state = state;
    }
    result
}

fn read_activity(path: &Path, external: &mut [ProcProcess]) -> Option<ActivityState> {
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
    Some(if rows.iter().any(|(_, _, _, busy)| *busy) {
        ActivityState::Busy
    } else {
        ActivityState::Idle
    })
}

fn agy_version(runtime: &dyn LinuxRuntime, binary: &Path) -> Option<String> {
    let (code, stdout, _) = runtime.run_command(binary, &["--version"], &[], 5).ok()?;
    let version = stdout.trim();
    (code == 0 && !version.is_empty())
        .then(|| redact_text(version, &[]).chars().take(120).collect())
}

fn journal_lines(runtime: &dyn LinuxRuntime, lines: usize) -> Result<Vec<String>, CoreError> {
    let lines = lines.clamp(1, 1000).to_string();
    let (code, stdout, stderr) = runtime.run_command(
        Path::new("journalctl"),
        &[
            "--user",
            "-u",
            SERVICE,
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
    let store = AgyStore::new(paths);
    let _lock = match action {
        ServiceAction::Status | ServiceAction::Logs => None,
        _ => Some(store.lock_clear()?),
    };
    let state = service_state(runtime);
    match action {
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
            let settled = control_service(runtime, operation, &state)?;
            Ok(service_data(action, &settled))
        }
        ServiceAction::Upgrade => upgrade(paths, runtime, state),
        ServiceAction::EnableLinger => {
            let user = effective_username(runtime).ok_or_else(|| {
                CoreError::CommandFailed(
                    "Could not resolve the effective user's name for linger".into(),
                )
            })?;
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
    }
}

fn upgrade(
    paths: &Paths,
    runtime: &dyn LinuxRuntime,
    mut state: ServiceState,
) -> Result<ServiceData, CoreError> {
    let observed = preflight(paths, runtime, &state, false)?;
    let was_running = state.active_state == "active";
    if !was_running && observed.daemon_running {
        return Err(CoreError::blocked("An AGY daemon process is still running"));
    }
    let binary = runtime.agy_path()?;
    let previous_version = agy_version(runtime, &binary);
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
    let service = state.configured.map(|_| state.health());
    let Ok(processes) = runtime.list_proc_entries() else {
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
                runtime.signal_process(process.pid, force)?;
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

struct SwitchContext<'a> {
    store: AgyStore<'a>,
    runtime: &'a dyn LinuxRuntime,
    runner: &'a dyn AgyCliRunner,
    userinfo: &'a dyn UserInfoClient,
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
    let SwitchOptions {
        force_stop_external,
        dry_run,
        expected,
    } = options;
    let context = SwitchContext {
        store: AgyStore::new(paths),
        runtime,
        runner,
        userinfo,
    };
    let _lock = if dry_run {
        // Check for concurrent operations without creating or modifying the lock file.
        let lock = crate::vault::OperationLock::acquire_existing_shared(&paths.data_dir)?;
        super::require_tx_clear(&paths.data_dir)?;
        lock
    } else {
        Some(context.store.lock_clear()?)
    };
    let state = service_state(runtime);
    let initial = preflight(paths, runtime, &state, force_stop_external)?;
    let mut vault = context.store.load()?;
    let (account, slot) = vault.resolve_switch_target(alias)?;
    if let Some(expected) = expected {
        expected.check(slot, super::slots::read_file_token(paths)?.as_deref())?;
    }
    context
        .store
        .check_switch_idle(&vault, &slot.credential_id)?;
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
        let state = service_state(runtime);
        let observed = preflight(paths, runtime, &state, force_stop_external)?;
        require_same_scope(&initial.external, &observed.external)?;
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
        let result = context.execute(&mut vault, &target, &state, &observed.external);
        rollback_on_error(&context.store, runtime, result)?;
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

fn rollback_on_error(
    store: &AgyStore<'_>,
    runtime: &dyn LinuxRuntime,
    result: Result<(), CoreError>,
) -> Result<(), CoreError> {
    result.map_err(|original| {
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

impl SwitchContext<'_> {
    fn execute(
        &self,
        vault: &mut AgyVault,
        target: &SwitchTarget,
        service: &ServiceState,
        external: &[ProcProcess],
    ) -> Result<(), CoreError> {
        let data_dir = &self.store.paths.data_dir;
        let path = self.store.paths.gemini_dir().join(TOKEN_PATH);
        let pre_stop = read_bytes(&path, true)?;
        // Refuse a corrupt or linked app storage before stopping services.
        let _ = super::read_app_storage(self.store.paths)?;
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
            previous_active: vault.active.clone(),
            interrupted_pids: external.iter().map(|process| process.pid).collect(),
        };
        let save = |phase, payload: &AgyTransactionPayload| {
            save_tx(data_dir, &self.store.crypto, "linux", phase, payload)
        };
        save(AgyTxPhase::Stopping, &payload)?;
        terminate_external(self.store.paths, self.runtime, external)?;
        let stopped = if payload.was_running {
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

        let post_stop = read_bytes(&path, true)?;
        let archived = match post_stop.as_deref() {
            Some(raw) => self.archive_original(vault, target, pre_stop.as_deref(), raw)?,
            None => None,
        };
        payload.old_file_existed = post_stop.is_some();
        payload.original_token_b64 = archived
            .as_ref()
            .or(post_stop.as_ref())
            .map(|bytes| STANDARD.encode(bytes));
        self.write_target(vault, &path, &payload)?;
        // Re-read the latest onboarding state right before changing it so only the
        // two owned keys change and the journal holds their pre-switch values.
        let app_storage = {
            let slot = vault
                .slot(&payload.target_credential_id)
                .ok_or_else(|| CoreError::Internal("Verified AGY slot is missing".into()))?;
            super::prepare_app_storage(self.store.paths, &slot.token_payload)?
        };
        if let Some(update) = &app_storage {
            update.record(&mut payload);
            save(AgyTxPhase::Writing, &payload)?;
            update.write()?;
        }

        save(AgyTxPhase::Starting, &payload)?;
        if payload.was_running {
            control_service(self.runtime, "start", &stopped)?;
        }
        remove_tx(data_dir)
    }

    fn write_target(
        &self,
        vault: &mut AgyVault,
        path: &Path,
        payload: &AgyTransactionPayload,
    ) -> Result<(), CoreError> {
        save_tx(
            &self.store.paths.data_dir,
            &self.store.crypto,
            "linux",
            AgyTxPhase::Writing,
            payload,
        )?;
        let slot = vault
            .slot(&payload.target_credential_id)
            .ok_or_else(|| CoreError::Internal("Verified AGY slot is missing".into()))?;
        let target_raw = encode_json(&slot.token_payload)?;
        let active = ActiveAgyRecord::new(slot, &slot.token_payload, &target_raw);
        atomic_write(path, &target_raw)?;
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
        let before = pre_stop.and_then(|bytes| {
            let token = parse_cli_token(bytes).ok()?;
            identify(bytes, &token)
        });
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
                .unwrap_or_default(),
            email: account
                .map(|account| account.email.clone())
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
                Err(CoreError::CredentialInvalid(_)) if pre_stop == Some(raw) => return Ok(None),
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
    if record.platform != "linux" {
        return Err(CoreError::RecoveryRequired(
            "Recover the AGY transaction on the platform where it was created".into(),
        ));
    }
    (|| {
        let payload = record.payload(&store.crypto)?;
        rollback(store, runtime, record.phase, &payload)?;
        remove_tx(&store.paths.data_dir)?;
        Ok(Some(payload))
    })()
    .map_err(|error| recovery_failed(store, error))
}

fn rollback(
    store: &AgyStore<'_>,
    runtime: &dyn LinuxRuntime,
    phase: AgyTxPhase,
    payload: &AgyTransactionPayload,
) -> Result<(), CoreError> {
    let mut state = service_state(runtime);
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
        let daemon_running = runtime
            .list_proc_entries()?
            .iter()
            .any(|process| state.is_daemon(process));
        if state.running() || state.main_pid != 0 || payload.was_running || daemon_running {
            state = control_service(runtime, "stop", &state)?;
        } else if state.active_state == "unknown" {
            return Err(CoreError::blocked(
                "AGY service state could not be confirmed for rollback",
            ));
        }
        let path = store.paths.gemini_dir().join(TOKEN_PATH);
        if let Some(bytes) = original {
            atomic_write(&path, &bytes)?;
        } else {
            match remove_file(&path) {
                Err(CoreError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {}
                result => result?,
            }
        }
        let mut vault = store.load()?;
        vault.active.clone_from(&payload.previous_active);
        store.save(&vault)?;
        super::restore_app_storage(store.paths, payload)?;
    }
    if payload.was_running {
        control_service(runtime, "start", &state)?;
    }
    Ok(())
}

pub fn recover_with(paths: &Paths, runtime: &dyn LinuxRuntime) -> Result<RecoverData, CoreError> {
    let store = AgyStore::new(paths);
    let _lock = store.lock()?;
    let payload = recover_locked(&store, runtime)?;
    let recovered = payload.is_some();
    Ok(RecoverData {
        provider: AccountProvider::Agy,
        recovered,
        status: if recovered { "recovered" } else { "clean" }.into(),
        message: if recovered {
            "Restored the previous AGY login and service state"
        } else {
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
            stop_tree(&mut child);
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
    }

    impl AgyCliRunner for RealLinuxRuntime {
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

    pub fn recover(paths: &Paths) -> Result<RecoverData, CoreError> {
        recover_with(paths, &RealLinuxRuntime::default())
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
}

#[cfg(unix)]
pub(crate) use native::health;
#[cfg(unix)]
pub(super) use native::switch_checked;
#[cfg(unix)]
pub use native::{process_health, recover, service, switch, RealLinuxRuntime};

#[cfg(test)]
mod tests;
