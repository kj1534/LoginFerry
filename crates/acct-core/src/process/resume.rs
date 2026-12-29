//! Metadata-only process generation and long-lived, non-killing tree observation.
use crate::{codex::resume_lease::ProcessIdentity, CoreError};
use sha2::{Digest, Sha256};
use std::{io, process::Child};

#[cfg(target_os = "linux")]
pub(super) fn pidfd(pid: u32) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    if pid == 0 || pid > i32::MAX as u32 {
        return Err(io::Error::other("invalid process identity"));
    }
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0u32) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) })
}
#[cfg(target_os = "linux")]
fn linux_generation(pid: u32) -> io::Result<String> {
    use std::os::unix::fs::MetadataExt;
    let raw = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    // comm can contain spaces and closing parentheses. Remaining fields start at 3.
    let (_, rest) = raw
        .rsplit_once(") ")
        .ok_or_else(|| io::Error::other("process generation unavailable"))?;
    let start: u64 = rest
        .split_whitespace()
        .nth(19)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| io::Error::other("process generation unavailable"))?;
    let namespace = std::fs::metadata(format!("/proc/{pid}/ns/pid"))?;
    let own = std::fs::metadata("/proc/self/ns/pid")?;
    if namespace.ino() != own.ino() || namespace.dev() != own.dev() {
        return Err(io::Error::other("process namespace differs"));
    }
    Ok(format!("{}:{}:{start}", own.dev(), own.ino()))
}

#[cfg(target_os = "linux")]
fn identity(pid: u32) -> Result<ProcessIdentity, CoreError> {
    let _pid = pidfd(pid)?;
    let generation = linux_generation(pid)?;
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
    let euid: u32 = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|v| v.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| io::Error::other("process principal unavailable"))?;
    // SAFETY: no arguments or pointers.
    if euid != unsafe { libc::geteuid() } {
        return Err(io::Error::other("process principal differs").into());
    }
    let image = std::fs::read_link(format!("/proc/{pid}/exe"))?;
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::metadata(format!("/proc/{pid}/exe"))?;
    let mut hash = Sha256::new();
    hash.update(image.as_os_str().as_encoded_bytes());
    hash.update(metadata.dev().to_be_bytes());
    hash.update(metadata.ino().to_be_bytes());
    if linux_generation(pid)? != generation {
        return Err(io::Error::other("process generation changed").into());
    }
    Ok(ProcessIdentity {
        pid,
        generation,
        image: format!("{:x}", hash.finalize()),
        principal: format!("{:x}", Sha256::digest(euid.to_be_bytes())),
    })
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::{
        mem::size_of,
        os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
        ptr::null_mut,
    };
    use windows_sys::Win32::{
        Foundation::{FILETIME, HANDLE},
        Security::{
            GetLengthSid, GetTokenInformation, IsValidSid, TokenUser, TOKEN_QUERY, TOKEN_USER,
        },
        System::Threading::{
            GetCurrentProcess, GetProcessId, GetProcessTimes, OpenProcess, OpenProcessToken,
            QueryFullProcessImageNameW, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE,
        },
    };
    pub(super) fn generation(handle: HANDLE) -> io::Result<String> {
        let mut created = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: one retained live process handle and valid outputs.
        if unsafe { GetProcessTimes(handle, &mut created, &mut exit, &mut kernel, &mut user) } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let stamp = ((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64;
        if stamp == 0 {
            return Err(io::Error::other("process generation unavailable"));
        }
        Ok(stamp.to_string())
    }
    fn sid(handle: HANDLE) -> io::Result<Vec<u8>> {
        // SAFETY: token and aligned sized buffer stay alive while reading SID.
        unsafe {
            let mut token = null_mut();
            if OpenProcessToken(handle, TOKEN_QUERY, &mut token) == 0 {
                return Err(io::Error::last_os_error());
            }
            let token = OwnedHandle::from_raw_handle(token);
            let mut len = 0;
            GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut len);
            if (len as usize) < size_of::<TOKEN_USER>() || len > 65536 {
                return Err(io::Error::other("process principal unavailable"));
            }
            let mut buffer = vec![0usize; (len as usize).div_ceil(size_of::<usize>())];
            if GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                buffer.as_mut_ptr().cast(),
                len,
                &mut len,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let sid = (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid;
            if IsValidSid(sid) == 0 {
                return Err(io::Error::other("process principal unavailable"));
            }
            Ok(std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize).to_vec())
        }
    }
    pub(super) fn identity(handle: HANDLE, pid: u32) -> Result<ProcessIdentity, CoreError> {
        if unsafe { GetProcessId(handle) } != pid {
            return Err(io::Error::other("process generation changed").into());
        }
        let generation = generation(handle)?;
        let principal = sid(handle)?;
        if principal != sid(unsafe { GetCurrentProcess() })? {
            return Err(io::Error::other("process principal differs").into());
        }
        let mut image = vec![0u16; 32768];
        let mut size = image.len() as u32;
        if unsafe { QueryFullProcessImageNameW(handle, 0, image.as_mut_ptr(), &mut size) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let image = String::from_utf16(&image[..size as usize])
            .map_err(|_| io::Error::other("process image unavailable"))?;
        let path = std::path::PathBuf::from(image).canonicalize()?;
        // System executables (including cmd.exe) can legitimately be hard-linked.
        // Query the real file object without rejecting that case or reading contents.
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
            FILE_SHARE_WRITE,
        };
        let file = std::fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
            || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (info.nFileIndexHigh == 0 && info.nFileIndexLow == 0)
        {
            return Err(io::Error::other("process image unavailable").into());
        }
        let mut hash = Sha256::new();
        hash.update(path.as_os_str().as_encoded_bytes());
        for field in [
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
            info.ftCreationTime.dwHighDateTime,
            info.ftCreationTime.dwLowDateTime,
            info.ftLastWriteTime.dwHighDateTime,
            info.ftLastWriteTime.dwLowDateTime,
            info.nFileSizeHigh,
            info.nFileSizeLow,
        ] {
            hash.update(field.to_be_bytes());
        }
        Ok(ProcessIdentity {
            pid,
            generation,
            image: format!("{:x}", hash.finalize()),
            principal: format!("{:x}", Sha256::digest(principal)),
        })
    }
    pub(super) fn self_identity() -> Result<ProcessIdentity, CoreError> {
        identity(unsafe { GetCurrentProcess() }, std::process::id())
    }
    pub(super) fn active(expected: &ProcessIdentity) -> bool {
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                expected.pid,
            )
        };
        if handle.is_null() {
            return false;
        }
        let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
        generation(handle.as_raw_handle()).is_ok_and(|v| v == expected.generation)
            && unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) } == 258
    }
}

pub(crate) fn resume_self_identity() -> Result<ProcessIdentity, CoreError> {
    #[cfg(windows)]
    {
        win::self_identity()
    }
    #[cfg(target_os = "linux")]
    {
        identity(std::process::id())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Err(io::Error::other("process generation unavailable").into())
    }
}
pub(crate) fn resume_child_identity(child: &Child) -> Result<ProcessIdentity, CoreError> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        win::identity(child.as_raw_handle(), child.id())
    }
    #[cfg(target_os = "linux")]
    {
        identity(child.id())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = child;
        Err(io::Error::other("process generation unavailable").into())
    }
}
pub(crate) fn resume_identity_active(expected: &ProcessIdentity) -> bool {
    #[cfg(windows)]
    {
        win::active(expected)
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(_pid) = pidfd(expected.pid) else {
            return false;
        };
        linux_generation(expected.pid).is_ok_and(|v| v == expected.generation)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = expected;
        false
    }
}
pub(crate) fn resume_group_active(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        if pid == 0 || pid > i32::MAX as u32 {
            return true;
        }
        // SAFETY: sig 0 observes process group existence; never sends a signal.
        unsafe {
            libc::kill(-(pid as i32), 0) == 0
                || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        false
    }
}

/// Dedicated worker only, before spawning any native child. Detached Linux
/// descendants are reparented to this supervisor, not silently considered done.
pub(crate) fn resume_prepare_tree() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let _self = pidfd(std::process::id())?;
    #[cfg(target_os = "linux")]
    if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    return Err(io::Error::other("owned resume tree unavailable"));
    #[allow(unreachable_code)]
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::{
        os::unix::process::CommandExt,
        path::Path,
        process::{Command, Stdio},
    };
    const MODE: &str = "LF_RESUME_TREE_FIXTURE";
    const MARKER: &str = "LF_RESUME_TREE_MARKER";
    const TEST: &str =
        "process::resume::tests::linux_long_wait_has_actual_root_and_detached_descendant_results";
    fn command(mode: &str, marker: &Path) -> Command {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", TEST, "--nocapture"])
            .env(MODE, mode)
            .env(MARKER, marker)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd
    }
    #[test]
    #[allow(clippy::zombie_processes)] // synthetic root exits while its helper is adopted by the worker
    fn linux_long_wait_has_actual_root_and_detached_descendant_results() {
        if let Ok(mode) = std::env::var(MODE) {
            let marker = std::path::PathBuf::from(std::env::var_os(MARKER).unwrap());
            match mode.as_str() {
                "leaf" | "leaf-fails" => {
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    std::fs::write(marker, b"completed").unwrap();
                    if mode == "leaf-fails" {
                        std::process::exit(7);
                    }
                }
                "root" | "root-helper-fails" | "root-fails" => {
                    command(
                        if mode == "root-helper-fails" {
                            "leaf-fails"
                        } else {
                            "leaf"
                        },
                        &marker,
                    )
                    .process_group(0)
                    .spawn()
                    .unwrap();
                    if mode == "root-fails" {
                        std::process::exit(3);
                    }
                }
                _ => panic!("invalid synthetic mode"),
            }
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("leaf-complete");
        for (mode, status, positive) in [
            ("root", 0, true),
            ("root-fails", 3, true),
            ("root-helper-fails", 0, false),
        ] {
            let mut child =
                super::super::spawn_background_evidenced(&mut command(mode, &marker)).unwrap();
            let actual = child.wait_resume_tree().unwrap();
            assert_eq!(actual.code(), Some(status));
            // Positive reflects the observed descendants. Root status is
            // still checked independently in supervise before grant settlement.
            if status == 0 {
                assert_eq!(child.positive_completion(), positive);
            }
            assert_eq!(std::fs::read(&marker).unwrap(), b"completed");
            std::fs::remove_file(&marker).unwrap();
        }
    }
}

#[cfg(all(test, windows))]
mod win_wait_tests {
    use super::super::spawn_background_evidenced;
    use std::{
        path::Path,
        process::{Command, Stdio},
        time::Duration,
    };
    const MODE: &str = "LF_FIXTURE_RESUME_WIN_TREE";
    const DIR: &str = "LF_FIXTURE_RESUME_WIN_DIR";
    const TEST:&str="process::resume::win_wait_tests::long_wait_observes_the_owned_tree_without_promoting_a_failing_descendant";
    fn fixture(mode: &str, d: &Path) -> Command {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", TEST, "--nocapture"])
            .env(MODE, mode)
            .env(DIR, d)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .stdin(Stdio::null());
        c
    }
    #[test]
    #[allow(clippy::zombie_processes)] // the containing Job is observed by the outside test
    fn long_wait_observes_the_owned_tree_without_promoting_a_failing_descendant() {
        if let Ok(mode) = std::env::var(MODE) {
            let d = std::path::PathBuf::from(std::env::var_os(DIR).unwrap());
            match mode.as_str() {
                "root" => {
                    fixture("failing-helper", &d).spawn().unwrap();
                }
                "failing-helper" => {
                    std::thread::sleep(Duration::from_millis(350));
                    std::fs::write(d.join("ended"), b"ended").unwrap();
                    std::process::exit(7);
                }
                "root-only" => {
                    std::thread::sleep(Duration::from_millis(80));
                }
                _ => panic!("invalid synthetic marker"),
            }
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        for (mode, all_ok) in [("root-only", true), ("root", false)] {
            let mut c = spawn_background_evidenced(&mut fixture(mode, tmp.path())).unwrap();
            assert!(c.wait_resume_tree().unwrap().success());
            assert_eq!(c.positive_completion(), all_ok);
        }
        assert!(tmp.path().join("ended").is_file());
    }
}
