use std::{
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use crate::{process, CoreError};

pub fn require_codex_closed() -> Result<(), CoreError> {
    let pids = codex_processes().map_err(inventory_error)?;
    if pids.is_empty() {
        Ok(())
    } else {
        Err(CoreError::PreflightBlocked {
            message: "Codex processes are still running. Close them before switching accounts"
                .into(),
            details: Some(serde_json::json!({ "pids": pids })),
        })
    }
}

pub fn stop_codex_processes(timeout_secs: u64) -> Result<Vec<u32>, CoreError> {
    let start = Instant::now();
    let timeout = Duration::from_secs(timeout_secs);
    let stopped = terminate_codex_processes().map_err(inventory_error)?;
    loop {
        let pids = codex_processes().map_err(inventory_error)?;
        if pids.is_empty() {
            return Ok(stopped);
        }
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err(CoreError::PreflightBlocked {
                message: "Timed out waiting for Codex processes to stop".into(),
                details: Some(serde_json::json!({ "pids": pids })),
            });
        }
        thread::sleep(remaining.min(Duration::from_millis(100)));
    }
}

fn inventory_error(error: CoreError) -> CoreError {
    match error {
        CoreError::Io(error) => {
            CoreError::blocked(format!("Could not inspect Codex processes: {error}"))
        }
        error => error,
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn inspect_error(pid: u32, error: impl std::fmt::Display) -> CoreError {
    CoreError::blocked(format!(
        "Could not inspect Codex process PID {pid}: {error}"
    ))
}

pub fn start_codex_desktop() -> Result<(), CoreError> {
    let mut command = desktop_command()?;
    process::background_handoff(&mut command)?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| CoreError::CommandFailed(format!("Could not launch Codex: {error}")))?;
    // Reap launchers and applications in long-lived callers too.
    thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

#[cfg(target_os = "macos")]
fn desktop_command() -> Result<Command, CoreError> {
    let system = std::path::PathBuf::from("/Applications/Codex.app");
    let user = std::env::var_os("HOME").map(|home| Path::new(&home).join("Applications/Codex.app"));
    let bundle = [Some(system), user]
        .into_iter()
        .flatten()
        .find(|bundle| process::executable(&bundle.join("Contents/MacOS/Codex")))
        .ok_or_else(|| CoreError::CommandFailed("Could not find Codex.app".into()))?;
    let mut command = Command::new("/usr/bin/open");
    command.arg("-a").arg(bundle);
    Ok(command)
}

#[cfg(target_os = "linux")]
const LINUX_DESKTOP_ROOTS: [&str; 2] = ["/opt/Codex", "/opt/codex-desktop"];

#[cfg(target_os = "linux")]
fn linux_desktop_images() -> impl Iterator<Item = std::path::PathBuf> {
    LINUX_DESKTOP_ROOTS
        .into_iter()
        .map(Path::new)
        .filter(|root| root.join("resources/app.asar").is_file())
        .filter_map(|root| root.canonicalize().ok().map(|root| root.join("codex")))
        .filter(|image| {
            image
                .canonicalize()
                .is_ok_and(|resolved| resolved == *image)
        })
        .filter(|image| process::executable(image))
}

#[cfg(target_os = "linux")]
fn desktop_command() -> Result<Command, CoreError> {
    linux_desktop_images()
        .next()
        .map(Command::new)
        .ok_or_else(|| CoreError::CommandFailed("Could not find a Codex desktop launcher".into()))
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn desktop_command() -> Result<Command, CoreError> {
    Err(CoreError::CommandFailed(
        "Launching Codex desktop is unsupported on this platform".into(),
    ))
}

#[cfg(windows)]
fn desktop_command() -> Result<Command, CoreError> {
    use std::{env, path::PathBuf};

    if let Some(root) = env::var_os("SystemRoot").map(PathBuf::from) {
        let mut package = Command::new(root.join("System32/WindowsPowerShell/v1.0/powershell.exe"));
        package.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-AppxPackage -Name OpenAI.Codex | ForEach-Object { \
             $family = $_.PackageFamilyName; \
             (Get-AppxPackageManifest -Package $_.PackageFullName).Package.Applications.Application | \
             Where-Object { $_.Executable -match '^(app[\\\\/])?(Codex|ChatGPT)\\.exe$' } | \
             ForEach-Object { $family + '!' + $_.Id } }",
        ]);
        if let Ok((true, output)) = process::output(&mut package, "Codex package lookup", 5) {
            if let Some(aumid) = String::from_utf8_lossy(&output)
                .lines()
                .map(str::trim)
                .find(|id| {
                    id.to_ascii_lowercase().starts_with("openai.codex_")
                        && id.contains('!')
                        && id
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"._-!".contains(&c))
                })
            {
                let mut command = Command::new(root.join("explorer.exe"));
                command.arg(format!(r"shell:AppsFolder\{aumid}"));
                return Ok(command);
            }
        }
    }

    windows::standalone_images()
        .find(|image| process::executable(image))
        .map(Command::new)
        .ok_or_else(|| CoreError::CommandFailed("Could not find a Codex desktop launcher".into()))
}

pub(crate) fn codex_version(path: &Path) -> Result<String, CoreError> {
    let mut command = process::command_for(path.as_os_str());
    command.arg("--version");
    let (success, bytes) = process::output(&mut command, "Codex version check", 5)?;
    let output = std::str::from_utf8(&bytes).unwrap_or_default().trim();
    let version = output.strip_prefix("codex-cli ").unwrap_or(output);
    let numeric = version.split(['-', '+']).next().unwrap_or_default();
    if success
        && numeric.split('.').count() == 3
        && numeric.split('.').all(|part| part.parse::<u64>().is_ok())
        && version
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-+".contains(&c))
    {
        return Ok(format!("Codex {version}"));
    }
    Err(CoreError::CommandFailed(
        "Codex --version did not return a valid version".into(),
    ))
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LinuxInspection {
    Preflight,
    Termination,
}

#[cfg(target_os = "linux")]
pub(super) fn inspect_linux_process(
    path: &Path,
    uid: u32,
    images: &[std::path::PathBuf],
    inspection: LinuxInspection,
) -> std::io::Result<bool> {
    use std::{
        ffi::OsStr,
        fs,
        io::{self, ErrorKind},
        os::unix::{ffi::OsStrExt, fs::MetadataExt},
    };

    let owner = fs::metadata(path)?.uid();
    // /proc entries can appear root-owned for non-dumpable processes.
    if owner != uid && owner != 0 {
        return Ok(false);
    }
    let unavailable = |error: &io::Error| {
        matches!(
            error.kind(),
            ErrorKind::NotFound | ErrorKind::PermissionDenied
        )
    };
    let image_error = match fs::read_link(path.join("exe")) {
        Ok(image) => {
            let base = image.as_os_str().as_bytes().strip_suffix(b" (deleted)");
            let candidate =
                base.map_or(image.as_path(), |bytes| Path::new(OsStr::from_bytes(bytes)));
            let matches = images.contains(&image)
                || (inspection == LinuxInspection::Preflight
                    && base.is_some_and(|base| {
                        images
                            .iter()
                            .any(|known| known.as_os_str() == OsStr::from_bytes(base))
                    }));
            if matches {
                None
            } else if inspection == LinuxInspection::Preflight
                && plausible_linux_desktop_image(candidate, base.is_some())
            {
                Some(io::Error::other(
                    "A Codex process from a previous install root is still running",
                ))
            } else {
                return Ok(false);
            }
        }
        Err(error) if inspection == LinuxInspection::Termination => {
            return if unavailable(&error) {
                Ok(false)
            } else {
                Err(error)
            };
        }
        Err(error) => Some(error),
    };
    let status = fs::read(path.join("status"))?;
    let status = String::from_utf8_lossy(&status);
    let field = |prefix| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .map(str::trim_start)
    };
    let effective_uid =
        field("Uid:").and_then(|uids| uids.split_whitespace().nth(1)?.parse::<u32>().ok());
    if effective_uid != Some(uid)
        || field("State:").is_some_and(|state| state.starts_with(['Z', 'X']))
    {
        return Ok(false);
    }
    match image_error {
        None => Ok(true),
        Some(error)
            if !unavailable(&error)
                || field("Name:").is_some_and(|name| name.eq_ignore_ascii_case("codex")) =>
        {
            // The process is still present, even if its executable link was absent.
            Err(io::Error::other(error))
        }
        Some(_) => Ok(false),
    }
}

#[cfg(target_os = "linux")]
fn plausible_linux_desktop_image(path: &Path, deleted: bool) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if !matches!(name, "codex" | "chatgpt") {
        return false;
    }
    if !deleted {
        return path
            .parent()
            .is_some_and(|dir| dir.join("resources/app.asar").is_file());
    }
    let text = path.to_string_lossy();
    !text.starts_with("/tmp/")
        && !text.starts_with("/var/tmp/")
        && !matches!(
            path.parent().and_then(Path::to_str),
            Some("/bin" | "/usr/bin" | "/usr/local/bin")
        )
        && (text.starts_with("/usr/lib/")
            || text.starts_with("/usr/share/")
            || text.starts_with("/opt/")
            || text.starts_with("/snap/")
            || text.starts_with("/app/")
            || text.starts_with("/var/lib/flatpak/")
            || text.contains("/.local/share/"))
}

#[cfg(target_os = "linux")]
pub fn codex_processes() -> Result<Vec<u32>, CoreError> {
    let images: Vec<_> = LINUX_DESKTOP_ROOTS
        .into_iter()
        .map(Path::new)
        .flat_map(|root| [Some(root.to_owned()), root.canonicalize().ok()])
        .flatten()
        .map(|root| root.join("codex"))
        .collect();
    linux_codex_processes(&images, LinuxInspection::Preflight)
}

#[cfg(target_os = "linux")]
fn linux_codex_processes(
    images: &[std::path::PathBuf],
    inspection: LinuxInspection,
) -> Result<Vec<u32>, CoreError> {
    use std::{fs, io::ErrorKind};
    if images.is_empty() {
        return Ok(Vec::new());
    }
    let uid = unsafe { libc::geteuid() };
    let mut pids = Vec::new();
    let proc = fs::read_dir("/proc").map_err(|error| {
        CoreError::blocked(format!(
            "Cannot inventory Codex processes through /proc: {error}"
        ))
    })?;
    for item in proc {
        let item = item?;
        let Ok(pid) = item.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        match inspect_linux_process(&item.path(), uid, images, inspection) {
            Ok(true) => pids.push(pid),
            Ok(false) => (),
            Err(error) if error.kind() == ErrorKind::NotFound => (),
            Err(error) => return Err(inspect_error(pid, error)),
        }
    }
    pids.sort_unstable();
    Ok(pids)
}

#[cfg(target_os = "linux")]
fn terminate_codex_processes() -> Result<Vec<u32>, CoreError> {
    use std::{
        io,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        path::PathBuf,
    };

    let uid = unsafe { libc::geteuid() };
    let images: Vec<_> = linux_desktop_images().collect();
    let mut stopped = Vec::new();
    for pid in linux_codex_processes(&images, LinuxInspection::Termination)? {
        // Bind to the process before rechecking its UID and image. The descriptor
        // cannot refer to a replacement if the numeric PID is recycled later.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
        if fd == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ESRCH) {
                continue;
            }
            return Err(CoreError::blocked(format!(
                "Could not open a Codex process handle for PID {pid}: {error}"
            )));
        }
        let handle = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        let path = PathBuf::from(format!("/proc/{pid}"));
        match inspect_linux_process(&path, uid, &images, LinuxInspection::Termination) {
            Ok(true) => (),
            Ok(false) => continue,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(CoreError::blocked(format!(
                    "Could not verify Codex process PID {pid}: {error}"
                )));
            }
        }
        let result = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                handle.as_raw_fd(),
                libc::SIGTERM,
                std::ptr::null::<libc::siginfo_t>(),
                0u32,
            )
        };
        if result == 0 {
            stopped.push(pid);
        } else {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(CoreError::CommandFailed(format!(
                    "Could not stop Codex process PID {pid}: {error}"
                )));
            }
        }
    }
    Ok(stopped)
}

#[cfg(target_os = "macos")]
pub fn codex_processes() -> Result<Vec<u32>, CoreError> {
    let mut command = Command::new("/bin/ps");
    command.args(["-axo", "uid=,pid=,state=,ucomm="]);
    let (success, output) =
        process::output(&mut command, "Codex process inventory", 5).map_err(|error| {
            CoreError::blocked(format!("Cannot inventory macOS Codex processes: {error}"))
        })?;
    if !success {
        return Err(CoreError::blocked("Cannot inventory macOS Codex processes"));
    }
    let uid = unsafe { libc::geteuid() };
    let mut pids = Vec::new();
    for line in String::from_utf8_lossy(&output).lines() {
        let mut columns = line.split_whitespace();
        let (Some(owner), Some(pid), Some(state), name) = (
            columns.next().and_then(|value| value.parse::<u32>().ok()),
            columns.next().and_then(|value| value.parse::<u32>().ok()),
            columns.next(),
            columns.next(),
        ) else {
            return Err(CoreError::blocked(
                "Incomplete macOS Codex process inventory",
            ));
        };
        if owner != uid || state.starts_with('Z') {
            continue;
        }
        let image = match macos_process_image(pid) {
            Ok(image) => image,
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => continue,
            Err(error) if matches!(name, Some("Codex" | "ChatGPT")) => {
                return Err(inspect_error(pid, error));
            }
            Err(_) => continue,
        };
        if is_macos_desktop_image_with(&image, verify_macos_bundle_signature)
            .map_err(|error| inspect_error(pid, error))?
        {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    Ok(pids)
}

#[cfg(target_os = "macos")]
fn macos_process_image(pid: u32) -> std::io::Result<std::path::PathBuf> {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let mut buffer = [0; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let size =
        unsafe { libc::proc_pidpath(pid as i32, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
    if size <= 0 {
        return Err(std::io::Error::last_os_error());
    }
    let path = &buffer[..size as usize];
    Ok(OsStr::from_bytes(path.strip_suffix(b"\0").unwrap_or(path)).into())
}

#[cfg(target_os = "macos")]
pub(super) fn is_macos_desktop_image(image: &Path) -> Result<bool, CoreError> {
    is_macos_desktop_image_with(image, |_| Ok(true))
}

#[cfg(target_os = "macos")]
pub(super) fn is_macos_desktop_image_with(
    image: &Path,
    verify_signature: impl FnOnce(&Path) -> Result<bool, CoreError>,
) -> Result<bool, CoreError> {
    let Some(executable @ ("Codex" | "ChatGPT")) = image.file_name().and_then(|name| name.to_str())
    else {
        return Ok(false);
    };
    let Some(macos) = image
        .parent()
        .filter(|path| path.ends_with("Codex.app/Contents/MacOS"))
    else {
        return Ok(false);
    };
    let plist = macos.with_file_name("Info.plist");
    let read_key = |key| {
        let mut command = Command::new("/usr/bin/plutil");
        command
            .args(["-extract", key, "raw", "-expect", "string", "-n"])
            .arg(&plist);
        let (success, output) = process::output(&mut command, "Codex bundle metadata", 5)?;
        if !success {
            return Err(CoreError::blocked(format!(
                "Cannot read Codex bundle metadata key {key}"
            )));
        }
        Ok(String::from_utf8_lossy(&output).into_owned())
    };
    let metadata_ok = matches!(
        read_key("CFBundleIdentifier")?.as_str(),
        "com.openai.codex" | "com.openai.chat"
    ) && read_key("CFBundleExecutable")? == executable;
    if !metadata_ok {
        return Ok(false);
    }
    let Some(bundle) = macos.parent().and_then(Path::parent) else {
        return Ok(false);
    };
    verify_signature(bundle)
}

#[cfg(target_os = "macos")]
fn verify_macos_bundle_signature(bundle: &Path) -> Result<bool, CoreError> {
    let mut verify = Command::new("/usr/bin/codesign");
    verify
        .args(["--verify", "--strict", "-R", macos_codesign_requirement()])
        .arg(bundle);
    let (ok, _) = process::output(&mut verify, "Codex bundle signature", 5)?;
    Ok(ok)
}

#[cfg(any(target_os = "macos", test))]
pub(super) const fn macos_codesign_requirement() -> &'static str {
    "anchor apple generic and (identifier \"com.openai.codex\" or identifier \"com.openai.chat\") and certificate leaf[subject.OU] = \"2DC432GLL2\""
}

#[cfg(target_os = "macos")]
fn terminate_codex_processes() -> Result<Vec<u32>, CoreError> {
    unsafe extern "C" {
        fn mach_port_deallocate(
            task: libc::mach_port_t,
            name: libc::mach_port_t,
        ) -> libc::kern_return_t;
    }

    let mut stopped = Vec::new();
    for pid in codex_processes()? {
        // Task ports keep termination bound to the verified process. macOS may
        // deny access to a hardened app, in which case it must be closed normally.
        let current = unsafe { libc::mach_task_self() };
        let mut task = 0;
        let open = unsafe { libc::task_for_pid(current, pid as i32, &mut task) };
        let verified = codex_processes().map(|pids| pids.contains(&pid));
        let result = if open == libc::KERN_SUCCESS {
            let result =
                matches!(verified, Ok(true)).then(|| unsafe { libc::task_terminate(task) });
            unsafe { mach_port_deallocate(current, task) };
            result
        } else {
            None
        };
        if !verified? {
            continue;
        }
        if result != Some(libc::KERN_SUCCESS) {
            return Err(CoreError::blocked(format!(
                "Could not stop Codex process PID {pid}"
            )));
        }
        stopped.push(pid);
    }
    Ok(stopped)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub fn codex_processes() -> Result<Vec<u32>, CoreError> {
    Err(CoreError::blocked(
        "Codex desktop process inventory is unsupported on this platform",
    ))
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn terminate_codex_processes() -> Result<Vec<u32>, CoreError> {
    Err(CoreError::blocked(
        "Safe Codex process termination is unavailable on this platform",
    ))
}

#[cfg(windows)]
pub use windows::codex_processes;
#[cfg(windows)]
pub(crate) use windows::effective_sid;
#[cfg(all(windows, test))]
pub(super) use windows::is_desktop_image;
#[cfg(windows)]
use windows::terminate_codex_processes;

#[cfg(windows)]
mod windows {
    use std::{env, io, mem::size_of, path::PathBuf, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, APPMODEL_ERROR_NO_PACKAGE, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES,
            ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
        },
        Security::{EqualSid, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER},
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
                TH32CS_SNAPPROCESS,
            },
            Threading::{
                GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
                TerminateProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
                PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
            },
        },
    };

    use super::{inspect_error, CoreError, Path};

    // The windows-sys binding is behind Win32_Storage_Packaging_Appx.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetPackageFullName(process: HANDLE, length: *mut u32, name: *mut u16) -> u32;
    }

    pub(super) fn standalone_images() -> impl Iterator<Item = PathBuf> {
        env::var_os("LOCALAPPDATA")
            .into_iter()
            .flat_map(|local| {
                [
                    "Programs/Codex/Codex.exe",
                    "Programs/OpenAI Codex/Codex.exe",
                ]
                .map(|install| Path::new(&local).join(install))
            })
            .filter(|image| {
                let direct_file = |path: &Path| {
                    acct_path_guard::checked_metadata(path, None)
                        .is_ok_and(|meta| meta.is_some_and(|meta| meta.is_file()))
                };
                direct_file(image)
                    && image
                        .parent()
                        .is_some_and(|dir| direct_file(&dir.join("resources/app.asar")))
            })
            .flat_map(|image| {
                // Process queries can return the physical drive of a relocated profile.
                let resolved = image.canonicalize().ok();
                std::iter::once(image).chain(resolved)
            })
    }

    pub(in crate::codex) fn is_desktop_image(
        image: &Path,
        standalone: &[PathBuf],
        package_full_name: impl FnOnce() -> io::Result<Option<String>>,
    ) -> io::Result<bool> {
        let image = crate::journal::home_string(image)
            .to_ascii_lowercase()
            .replace('/', "\\");
        let mut parts = image.rsplit('\\');
        if !matches!(parts.next(), Some("codex.exe" | "chatgpt.exe")) {
            return Ok(false);
        }
        let package = match parts.next() {
            Some("app") => parts.next(),
            directory => directory,
        };
        if let Some(package) = package.filter(|name| {
            name.starts_with("openai.codex_")
                && name.ends_with("_2p2nqsd0c76g0")
                && parts.next() == Some("windowsapps")
        }) {
            return Ok(package_full_name()?.is_some_and(|name| name.eq_ignore_ascii_case(package)));
        }
        Ok(standalone.iter().any(|path| {
            crate::journal::home_string(path)
                .replace('/', "\\")
                .eq_ignore_ascii_case(&image)
        }))
    }

    fn package_full_name(process: HANDLE) -> io::Result<Option<String>> {
        // PACKAGE_FULL_NAME_MAX_LENGTH is 127, excluding the NUL terminator.
        let mut buffer = [0u16; 128];
        let mut len = buffer.len() as u32;
        match unsafe { GetPackageFullName(process, &mut len, buffer.as_mut_ptr()) } {
            APPMODEL_ERROR_NO_PACKAGE => Ok(None),
            ERROR_SUCCESS => {
                let name = &buffer[..len as usize - 1];
                String::from_utf16(name)
                    .map(Some)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
            }
            error => Err(io::Error::from_raw_os_error(error as i32)),
        }
    }

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    fn token_user(process: HANDLE) -> Result<Vec<usize>, CoreError> {
        let mut token = null_mut();
        // TOKEN_USER embeds a pointer into this aligned buffer. The buffer stays alive
        // through EqualSid and its allocation does not move when the Vec is returned.
        unsafe {
            if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
                return Err(CoreError::blocked(
                    "Cannot check the Windows user of a Codex process",
                ));
            }
            let token = OwnedHandle(token);
            let mut length = 0;
            GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut length);
            if (length as usize) < size_of::<TOKEN_USER>() {
                return Err(CoreError::blocked(
                    "Cannot determine Windows process identity",
                ));
            }
            let mut buffer = vec![0usize; (length as usize).div_ceil(size_of::<usize>())];
            if GetTokenInformation(
                token.0,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                length,
                &mut length,
            ) == 0
            {
                return Err(CoreError::blocked(
                    "Cannot determine Windows process identity",
                ));
            }
            Ok(buffer)
        }
    }

    /// Query only the OS identity of this process, never another user's credentials.
    pub(crate) fn effective_sid() -> Result<Vec<u8>, CoreError> {
        use windows_sys::Win32::Security::{GetLengthSid, IsValidSid};
        // SAFETY: token_user returns an aligned owned TOKEN_USER buffer; its SID
        // remains valid until copied, and the call uses our own process handle.
        unsafe {
            let user = token_user(GetCurrentProcess())?;
            let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
            if IsValidSid(sid) == 0 {
                return Err(CoreError::blocked("Cannot verify current Windows user"));
            }
            Ok(std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize).to_vec())
        }
    }

    pub fn codex_processes() -> Result<Vec<u32>, CoreError> {
        Ok(scan()?.into_iter().map(|(pid, _)| pid).collect())
    }

    pub(super) fn terminate_codex_processes() -> Result<Vec<u32>, CoreError> {
        let standalone: Vec<_> = standalone_images().collect();
        let mut stopped = Vec::new();
        for (pid, inspected) in scan()? {
            let process = unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
                    0,
                    pid,
                )
            };
            if process.is_null() {
                let error = io::Error::last_os_error();
                if unsafe { WaitForSingleObject(inspected.0, 0) } == WAIT_OBJECT_0 {
                    continue;
                }
                return Err(CoreError::blocked(format!(
                    "Could not open a Codex process handle for PID {pid}: {error}"
                )));
            }
            let process = OwnedHandle(process);
            // Keep the inventory handle open and verify the image on the handle used to terminate.
            if unsafe { WaitForSingleObject(inspected.0, 0) } == WAIT_OBJECT_0 {
                continue;
            }
            if !verify_desktop_process(&process, &standalone)
                .map_err(|error| inspect_error(pid, error))?
            {
                continue;
            }
            if unsafe { TerminateProcess(process.0, 1) } != 0 {
                stopped.push(pid);
            } else {
                let error = io::Error::last_os_error();
                if unsafe { WaitForSingleObject(process.0, 0) } != WAIT_OBJECT_0 {
                    return Err(CoreError::CommandFailed(format!(
                        "Could not stop Codex process PID {pid}: {error}"
                    )));
                }
            }
        }
        Ok(stopped)
    }

    fn process_image(process: HANDLE) -> io::Result<PathBuf> {
        use std::{ffi::OsString, os::windows::ffi::OsStringExt};

        let mut path = vec![0u16; 32768];
        let mut len = path.len() as u32;
        if unsafe { QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut len) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(OsString::from_wide(&path[..len as usize]).into())
        }
    }

    fn verify_desktop_process(process: &OwnedHandle, standalone: &[PathBuf]) -> io::Result<bool> {
        let inspected = process_image(process.0).and_then(|image| {
            is_desktop_image(&image, standalone, || package_full_name(process.0))
        });
        if unsafe { WaitForSingleObject(process.0, 0) } == WAIT_OBJECT_0 {
            return Ok(false);
        }
        inspected
    }

    fn scan() -> Result<Vec<(u32, OwnedHandle)>, CoreError> {
        let standalone: Vec<_> = standalone_images().collect();
        unsafe {
            let current = token_user(GetCurrentProcess())?;
            let current_sid = (*current.as_ptr().cast::<TOKEN_USER>()).User.Sid;
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snapshot == INVALID_HANDLE_VALUE {
                return Err(CoreError::blocked(
                    "Cannot inventory Windows Codex processes",
                ));
            }
            let snapshot = OwnedHandle(snapshot);
            let mut entry = PROCESSENTRY32W {
                dwSize: size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            if Process32FirstW(snapshot.0, &mut entry) == 0 {
                return Err(CoreError::blocked(format!(
                    "Cannot read Windows process inventory: {}",
                    io::Error::last_os_error()
                )));
            }
            let mut pids = Vec::new();
            loop {
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|c| *c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..end]).to_ascii_lowercase();
                if matches!(name.as_str(), "codex.exe" | "chatgpt.exe") {
                    let pid = entry.th32ProcessID;
                    let process = OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                        0,
                        pid,
                    );
                    if process.is_null() {
                        let error = io::Error::last_os_error();
                        // The snapshot can contain a PID that exited before OpenProcess.
                        if error.raw_os_error() != Some(ERROR_INVALID_PARAMETER as i32) {
                            return Err(inspect_error(pid, error));
                        }
                    } else {
                        let process = OwnedHandle(process);
                        if verify_desktop_process(&process, &standalone)
                            .map_err(|error| inspect_error(pid, error))?
                        {
                            match token_user(process.0) {
                                Ok(user) => {
                                    let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
                                    if EqualSid(current_sid, sid) != 0
                                        && WaitForSingleObject(process.0, 0) != WAIT_OBJECT_0
                                    {
                                        pids.push((pid, process));
                                    }
                                }
                                Err(_) if WaitForSingleObject(process.0, 0) == WAIT_OBJECT_0 => (),
                                Err(error) => return Err(inspect_error(pid, error)),
                            }
                        }
                    }
                }
                if Process32NextW(snapshot.0, &mut entry) == 0 {
                    break;
                }
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
                return Err(CoreError::blocked(format!(
                    "Windows process inventory was interrupted: {error}"
                )));
            }
            pids.sort_unstable_by_key(|(pid, _)| *pid);
            Ok(pids)
        }
    }
}
