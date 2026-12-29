use super::install;
use crate::{
    paths::Paths,
    vault::{self, OperationLock},
    CoreError,
};
use acct_protocol::maintenance_cli::{CliActivity, CliActivitySnapshot, CliActivityState, CliTool};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind},
    path::{Path, PathBuf},
};

const MAX_ENTRIES: usize = 16_384;
const GATE_DIR: &str = ".loginferry-maintenance";

/// Kept alive for the whole managed operation. Never remove a gate file.
pub struct MaintenanceRunGuard {
    _file: File,
}

#[cfg(all(windows, not(test)))]
use crate::paths::known_folder;
use crate::paths::os_home;

#[cfg(not(test))]
pub(super) fn profile_home(_paths: &Paths) -> Result<PathBuf, CoreError> {
    Ok(os_home()?.canonicalize()?)
}

#[cfg(test)]
pub(super) fn profile_home(paths: &Paths) -> Result<PathBuf, CoreError> {
    Ok(paths
        .codex_accounts_root
        .parent()
        .ok_or_else(|| CoreError::blocked("Unknown fixture home"))?
        .canonicalize()?)
}

#[cfg(all(windows, not(test)))]
pub(super) fn local_app_data(_paths: &Paths) -> Result<PathBuf, CoreError> {
    known_folder(windows_sys::core::GUID::from_u128(
        0xf1b32785_6fba_4fcf_9d55_7b8e7f157091,
    ))
}
#[cfg(all(windows, test))]
pub(super) fn local_app_data(paths: &Paths) -> Result<PathBuf, CoreError> {
    Ok(profile_home(paths)?.join("AppData/Local"))
}

#[cfg(all(windows, not(test)))]
pub(super) fn program_files() -> Result<PathBuf, CoreError> {
    known_folder(windows_sys::core::GUID::from_u128(
        0x905e63b6_c1bf_494e_b29c_65b732d3d21a,
    ))
}
#[cfg(all(windows, test))]
pub(super) fn program_files() -> Result<PathBuf, CoreError> {
    Err(CoreError::blocked("No fixture system installation"))
}

pub(super) fn data_root(paths: &Paths) -> Result<PathBuf, CoreError> {
    let home = profile_home(paths)?;
    if paths
        .codex_accounts_root
        .parent()
        .and_then(|p| p.canonicalize().ok())
        .as_ref()
        != Some(&home)
    {
        return Err(CoreError::blocked(
            "CLI update requires the OS user's default profile",
        ));
    }
    #[cfg(all(windows, not(test)))]
    let default = local_app_data(paths)?.join("AccountSwitcher");
    #[cfg(all(unix, not(test)))]
    let default = home.join(".local/share/account-switcher");
    #[cfg(test)]
    let default = home.join("maintenance-test-data");
    let actual = vault::resolved_path(&paths.data_dir)?;
    if actual != vault::resolved_path(&default)? {
        return Err(CoreError::blocked(
            "CLI update is available only from the default account data directory",
        ));
    }
    Ok(actual)
}

pub(super) fn gate_root(paths: &Paths) -> Result<PathBuf, CoreError> {
    let home = profile_home(paths)?;
    // Independent of --data-dir and HOME/USERPROFILE. Never create the profile.
    if !home.is_dir() {
        return Err(CoreError::blocked("The user profile is not a directory"));
    }
    Ok(home.join(GATE_DIR))
}

fn gate_file(paths: &Paths, tool: CliTool, create: bool) -> Result<Option<File>, CoreError> {
    let dir = gate_root(paths)?;
    if create {
        vault::create_private_dir(&dir)?;
    }
    let path = dir.join(format!("{}.lock", tool.as_str()));
    vault::check_file(&path)?;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(create)
        .truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        options
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = match options.open(&path) {
        Ok(file) => file,
        Err(error) if !create && error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !file.metadata()?.is_file() {
        return Err(CoreError::blocked("Invalid CLI maintenance lock"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        if meta.nlink() != 1 || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0
        {
            return Err(CoreError::blocked("CLI maintenance lock is not private"));
        }
    }
    vault::check_file(&path)?;
    Ok(Some(file))
}

pub(super) fn gate(
    paths: &Paths,
    tool: CliTool,
    exclusive: bool,
) -> Result<MaintenanceRunGuard, CoreError> {
    let file = gate_file(paths, tool, true)?
        .ok_or_else(|| CoreError::blocked("Unable to open CLI maintenance gate"))?;
    let lock = if exclusive {
        file.try_lock()
    } else {
        file.try_lock_shared()
    };
    match lock {
        Ok(()) => Ok(MaintenanceRunGuard { _file: file }),
        Err(fs::TryLockError::WouldBlock) => Err(CoreError::blocked(
            "CLI maintenance or a managed operation is already running",
        )),
        Err(fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Evidence {
    Idle,
    Busy,
    Unknown,
}

impl Evidence {
    fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Busy, _) | (_, Self::Busy) => Self::Busy,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => Self::Idle,
        }
    }
    fn reported(self) -> Option<bool> {
        match self {
            Self::Busy => Some(true),
            Self::Idle => Some(false),
            Self::Unknown => None,
        }
    }
}

fn observed_gate(paths: &Paths, tool: CliTool) -> Evidence {
    match gate_file(paths, tool, false) {
        Ok(None) => Evidence::Idle,
        Ok(Some(file)) => match file.try_lock() {
            Ok(()) => Evidence::Idle,
            Err(fs::TryLockError::WouldBlock) => Evidence::Busy,
            Err(_) => Evidence::Unknown,
        },
        Err(_) => Evidence::Unknown,
    }
}

fn busy_error(error: CoreError) -> Evidence {
    if matches!(error, CoreError::PreflightBlocked { ref message, .. } if message == "Another account operation is already running")
    {
        Evidence::Busy
    } else {
        Evidence::Unknown
    }
}

fn observe_lock(dir: &Path, name: &str) -> Evidence {
    match OperationLock::shared_if_present(dir, name) {
        Ok(_) => Evidence::Idle,
        Err(error) => busy_error(error),
    }
}

fn directory_entries(dir: &Path) -> Result<Vec<fs::DirEntry>, CoreError> {
    vault::reject_reparse_or_symlink(dir)?;
    let reader = match fs::read_dir(dir) {
        Ok(reader) => reader,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let entries = reader
        .take(MAX_ENTRIES + 1)
        .collect::<Result<Vec<_>, _>>()?;
    if entries.len() > MAX_ENTRIES {
        return Err(CoreError::blocked("CLI maintenance inventory is too large"));
    }
    Ok(entries)
}

fn old_lock_names(dir: &Path) -> Result<Vec<String>, CoreError> {
    let mut names = Vec::new();
    for entry in directory_entries(dir)? {
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| CoreError::blocked("Invalid managed lock name"))?;
        if name.ends_with(".lock") {
            vault::check_file(&entry.path())?;
            names.push(name);
        }
    }
    names.sort_unstable();
    Ok(names)
}

fn marker_present(dir: &Path) -> Result<bool, CoreError> {
    for entry in directory_entries(dir)? {
        if entry.file_type()?.is_dir() {
            let marker = entry.path().join(".acct-run-pending");
            vault::reject_reparse_or_symlink(&marker)?;
            if marker.try_exists()? {
                return Ok(true);
            }
        } else if entry.file_type()?.is_symlink() {
            return Err(CoreError::blocked("Cannot inspect linked AGY profile"));
        }
    }
    Ok(false)
}

fn legacy_dir(paths: &Paths, tool: CliTool) -> Option<PathBuf> {
    match tool {
        CliTool::Codex => Some(paths.data_dir.join("headless-locks")),
        CliTool::Agy => Some(paths.agy_homes_dir()),
        CliTool::Pi => None,
    }
}

fn pending(paths: &Paths, tool: CliTool) -> Result<bool, CoreError> {
    match tool {
        CliTool::Codex => Ok(!crate::journal::pending_files(&paths.data_dir)?.is_empty()),
        CliTool::Agy => {
            let tx = paths.data_dir.join(crate::agy::TX_FILE);
            vault::reject_reparse_or_symlink(&tx)?;
            Ok(tx.try_exists()? || marker_present(&paths.agy_homes_dir())?)
        }
        CliTool::Pi => Ok(false),
    }
}

#[cfg(not(test))]
fn scheduler_lock_root(_paths: &Paths) -> Result<PathBuf, CoreError> {
    crate::schedule::principal_scheduler_root()
}

#[cfg(test)]
fn scheduler_lock_root(paths: &Paths) -> Result<PathBuf, CoreError> {
    Ok(profile_home(paths)?.join("maintenance-test-data"))
}

fn managed(paths: &Paths, tool: CliTool) -> Evidence {
    let mut seen = observed_gate(paths, tool);
    if tool == CliTool::Codex {
        // Older scheduled wrappers might not use the maintenance gate yet.
        // Observe the same OS-principal scheduler resource, without creating it.
        seen = seen.combine(match scheduler_lock_root(paths) {
            Ok(root) => observe_lock(&root, "schedule.lock"),
            Err(_) => Evidence::Unknown,
        });
    }
    if let Some(dir) = legacy_dir(paths, tool) {
        seen = seen.combine(observe_lock(&paths.data_dir, "operation.lock"));
        match old_lock_names(&dir) {
            Ok(names) => {
                for name in names {
                    seen = seen.combine(observe_lock(&dir, &name));
                }
            }
            Err(_) => seen = seen.combine(Evidence::Unknown),
        }
    }
    seen.combine(match pending(paths, tool) {
        Ok(true) => Evidence::Busy,
        Ok(false) => Evidence::Idle,
        Err(_) => Evidence::Unknown,
    })
}

/// Also retain preexisting operation and slot locks for older invocations
/// that may not know the common gate. No credential contents are consulted.
pub(super) fn lock_legacy(paths: &Paths, tool: CliTool) -> Result<Vec<OperationLock>, CoreError> {
    let Some(dir) = legacy_dir(paths, tool) else {
        return Ok(Vec::new());
    };
    let mut locks = Vec::new();
    if tool == CliTool::Codex {
        // Match the scheduler -> operation -> slot ordering. Do not take an
        // old per-data-dir scheduler lock in place of the principal's lock.
        locks.push(OperationLock::at(
            &scheduler_lock_root(paths)?,
            "schedule.lock",
        )?);
    }
    locks.push(OperationLock::acquire(&paths.data_dir)?);
    if pending(paths, tool)? {
        return Err(CoreError::blocked(
            "Resolve the pending account operation before updating the CLI",
        ));
    }
    let mut names = old_lock_names(&dir)?;
    if tool == CliTool::Codex {
        // The registered roster uses metadata (not auth contents). Include
        // slots whose older invocation has not created a lock file yet.
        let homes = crate::codex::headless::Headless::from_paths(paths)?;
        for (alias, _) in homes.registered_slots()? {
            #[cfg(windows)]
            let alias = alias.to_ascii_lowercase();
            names.push(format!("{alias}.lock"));
        }
    }
    names.sort_unstable();
    names.dedup();
    for name in names {
        locks.push(OperationLock::at(&dir, &name)?);
    }
    if pending(paths, tool)? {
        return Err(CoreError::blocked(
            "A pending account operation appeared during update preflight",
        ));
    }
    Ok(locks)
}

#[derive(Default)]
struct Inventory {
    counts: [u32; 3],
    ambiguous: [bool; 3],
}

fn index(tool: CliTool) -> usize {
    match tool {
        CliTool::Codex => 0,
        CliTool::Agy => 1,
        CliTool::Pi => 2,
    }
}

impl Inventory {
    fn name(&mut self, name: &str) {
        let lower = name.trim().to_ascii_lowercase();
        let name = lower.strip_suffix(".exe").unwrap_or(&lower);
        if matches!(name, "acct" | "acct-scheduled" | "account-switcher") {
            // A different legacy controller can be using another profile.
            // Do not expose its process name or command line in the snapshot.
            self.ambiguous = [true; 3];
            return;
        }
        let tool = if matches!(name, "codex" | "chatgpt" | "codex-app-server")
            || name.starts_with("codex-")
        {
            Some(CliTool::Codex)
        } else if name == "agy"
            || name.starts_with("antigravity")
            || name.starts_with("language_server")
        {
            Some(CliTool::Agy)
        } else if name == "pi" {
            Some(CliTool::Pi)
        } else {
            // A Node or Bun wrapper is not evidence of an idle Pi/Codex CLI.
            // No process argv is collected in this portable heartbeat path.
            if matches!(name, "node" | "nodejs" | "bun" | "deno") {
                self.ambiguous[index(CliTool::Codex)] = true;
                self.ambiguous[index(CliTool::Pi)] = true;
            }
            None
        };
        if let Some(tool) = tool {
            self.counts[index(tool)] = self.counts[index(tool)].saturating_add(1);
        }
    }
}

#[cfg(target_os = "linux")]
fn inventory() -> io::Result<Inventory> {
    let mut inventory = Inventory::default();
    for (i, entry) in fs::read_dir("/proc")?.enumerate() {
        if i >= MAX_ENTRIES {
            return Err(io::Error::other("Process inventory too large"));
        }
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|v| v.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == std::process::id() {
            continue;
        }
        match fs::read_to_string(entry.path().join("comm")) {
            Ok(name) => inventory.name(&name),
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(_) => inventory.ambiguous = [true; 3],
        }
    }
    Ok(inventory)
}

#[cfg(windows)]
fn inventory() -> io::Result<Inventory> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE},
        System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        },
    };
    let mut inventory = Inventory::default();
    // Read only process image names; no process command lines, tokens or titles.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let mut row = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..std::mem::zeroed()
        };
        let mut found = Process32FirstW(snapshot, &mut row);
        let result = (|| {
            let mut count = 0;
            while found != 0 {
                count += 1;
                if count > MAX_ENTRIES {
                    return Err(io::Error::other("Process inventory too large"));
                }
                let len = row
                    .szExeFile
                    .iter()
                    .position(|v| *v == 0)
                    .unwrap_or(row.szExeFile.len());
                if row.th32ProcessID != std::process::id() {
                    inventory.name(&String::from_utf16_lossy(&row.szExeFile[..len]));
                }
                found = Process32NextW(snapshot, &mut row);
            }
            if io::Error::last_os_error().raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
                return Err(io::Error::last_os_error());
            }
            Ok(inventory)
        })();
        CloseHandle(snapshot);
        result
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
fn inventory() -> io::Result<Inventory> {
    Err(io::Error::other("No portable process inventory"))
}

fn evidence(paths: &Paths, tool: CliTool, found: Option<&Inventory>, locked: bool) -> CliActivity {
    let running = if locked {
        Evidence::Idle
    } else {
        managed(paths, tool)
    };
    let installed = install::installed(tool);
    let process_count = found.map(|s| s.counts[index(tool)]);
    let state = if running == Evidence::Busy {
        CliActivityState::ManagedBusy
    } else if process_count.is_some_and(|count| count > 0) {
        CliActivityState::ProcessPresent
    } else if running == Evidence::Unknown || found.is_none_or(|s| s.ambiguous[index(tool)]) {
        CliActivityState::Unknown
    } else if installed == Some(false) {
        CliActivityState::NotInstalled
    } else if installed.is_none() {
        CliActivityState::Unknown
    } else {
        CliActivityState::IdleObserved
    };
    CliActivity {
        tool,
        state,
        process_count,
        managed_busy: running.reported(),
    }
}

pub(super) fn one(paths: &Paths, tool: CliTool, locked: bool) -> CliActivity {
    evidence(paths, tool, inventory().ok().as_ref(), locked)
}

pub(super) fn snapshot(paths: &Paths, locked: Option<CliTool>) -> CliActivitySnapshot {
    let found = inventory().ok();
    CliActivitySnapshot {
        tools: CliTool::ALL
            .into_iter()
            .map(|tool| evidence(paths, tool, found.as_ref(), locked == Some(tool)))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn node_wrappers_are_unknown_and_real_images_are_counted() {
        let mut i = Inventory::default();
        i.name("node.exe");
        i.name("agy.exe");
        i.name("codex-app-server");
        assert_eq!(i.counts, [1, 1, 0]);
        assert_eq!(i.ambiguous, [true, false, true]);
    }

    #[test]
    fn common_gate_is_profile_wide_and_read_only_inspection_creates_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        fs::create_dir(&home).unwrap();
        let paths = Paths::from_dirs(home.clone(), dir.path().join("one"), None, None);
        let other = Paths::from_dirs(home.clone(), dir.path().join("two"), None, None);
        assert_eq!(observed_gate(&paths, CliTool::Agy), Evidence::Idle);
        assert!(!home.join(GATE_DIR).exists());
        let _run = gate(&paths, CliTool::Agy, false).unwrap();
        assert_eq!(observed_gate(&other, CliTool::Agy), Evidence::Busy);
        assert!(gate(&other, CliTool::Agy, true).is_err());
        let _peer = gate(&other, CliTool::Agy, false).unwrap();
        assert!(gate(&other, CliTool::Codex, true).is_ok());
    }

    #[test]
    fn codex_maintenance_observes_the_same_scheduler_lock_across_data_roots() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        let paths = Paths::from_dirs(home.clone(), home.join("one"), None, None);
        let other = Paths::from_dirs(home.clone(), home.join("two"), None, None);
        let root = scheduler_lock_root(&paths).unwrap();
        assert_eq!(managed(&other, CliTool::Codex), Evidence::Idle);
        assert!(!root.exists());
        let scheduler = OperationLock::at(&root, "schedule.lock").unwrap();
        assert_eq!(managed(&other, CliTool::Codex), Evidence::Busy);
        assert_eq!(managed(&other, CliTool::Agy), Evidence::Idle);
        assert!(lock_legacy(&other, CliTool::Codex).is_err());
        assert!(!other.data_dir.exists());
        drop(scheduler);
        let held = lock_legacy(&other, CliTool::Codex).unwrap();
        assert!(OperationLock::at(&root, "schedule.lock").is_err());
        drop(held);
        assert!(OperationLock::at(&root, "schedule.lock").is_ok());
    }

    #[test]
    fn legacy_pending_marker_does_not_read_token_contents() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::from_dirs(dir.path().to_owned(), dir.path().join("data"), None, None);
        let home = paths.agy_homes_dir().join("slot-synthetic");
        fs::create_dir_all(&home).unwrap();
        fs::write(home.join(".acct-run-pending"), b"fixture").unwrap();
        assert_eq!(managed(&paths, CliTool::Agy), Evidence::Busy);
        assert!(lock_legacy(&paths, CliTool::Agy).is_err());
    }

    #[test]
    fn update_refuses_data_directory_override_and_recognizes_legacy_controller() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_owned();
        let standard =
            Paths::from_dirs(home.clone(), home.join("maintenance-test-data"), None, None);
        let other = Paths::from_dirs(home.clone(), home.join("other-data"), None, None);
        assert!(data_root(&standard).is_ok());
        assert!(data_root(&other).is_err());
        assert_eq!(gate_root(&standard).unwrap(), gate_root(&other).unwrap());
        let mut inventory = Inventory::default();
        inventory.name("acct-scheduled.exe");
        assert_eq!(inventory.ambiguous, [true; 3]);
    }

    #[test]
    fn os_profile_does_not_follow_home_override() {
        const CHECK: &str = "LOGIN_FERRY_MAINTENANCE_HOME_FIXTURE";
        if let Some(fake) = std::env::var_os(CHECK) {
            assert_ne!(
                os_home().unwrap().canonicalize().unwrap(),
                PathBuf::from(fake).canonicalize().unwrap()
            );
            return;
        }
        let fake = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "maintenance_cli::activity::tests::os_profile_does_not_follow_home_override",
            ])
            .env(CHECK, fake.path())
            .env("HOME", fake.path())
            .env("USERPROFILE", fake.path())
            .output()
            .unwrap();
        assert!(status.status.success());
    }
}
