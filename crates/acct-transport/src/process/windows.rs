use std::{
    ffi::{c_void, OsStr, OsString},
    io,
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
        process::CommandExt,
    },
    path::Path,
    process::{Child, Command},
    ptr::{null, null_mut},
};

use crate::TransportError;
use windows_sys::Win32::System::JobObjects::{
    JobObjectExtendedLimitInformation, SetInformationJobObject,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_BREAKAWAY_OK,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};

#[repr(C)]
#[derive(Default)]
struct StartupInfo {
    size: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    x: u32,
    y: u32,
    x_size: u32,
    y_size: u32,
    x_chars: u32,
    y_chars: u32,
    fill_attribute: u32,
    flags: u32,
    show_window: u16,
    reserved_size: u16,
    reserved_bytes: *mut u8,
    stdin: RawHandle,
    stdout: RawHandle,
    stderr: RawHandle,
}

#[repr(C)]
#[derive(Default)]
struct ProcessInfo {
    process: RawHandle,
    thread: RawHandle,
    process_id: u32,
    thread_id: u32,
}

#[repr(C)]
#[derive(Default)]
struct ThreadEntry {
    size: u32,
    usage: u32,
    thread_id: u32,
    owner_pid: u32,
    base_priority: i32,
    delta_priority: i32,
    flags: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *const c_void,
        thread_attributes: *const c_void,
        inherit_handles: i32,
        creation_flags: u32,
        environment: *const c_void,
        current_directory: *const u16,
        startup: *const StartupInfo,
        info: *mut ProcessInfo,
    ) -> i32;
    fn WaitForSingleObject(handle: RawHandle, millis: u32) -> u32;
    #[cfg(test)]
    fn GetExitCodeProcess(handle: RawHandle, exit_code: *mut u32) -> i32;
    #[cfg(test)]
    fn TerminateProcess(handle: RawHandle, exit_code: u32) -> i32;
    fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> RawHandle;
    fn AssignProcessToJobObject(job: RawHandle, process: RawHandle) -> i32;
    fn TerminateJobObject(job: RawHandle, exit_code: u32) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> RawHandle;
    fn Thread32First(snapshot: RawHandle, entry: *mut ThreadEntry) -> i32;
    fn Thread32Next(snapshot: RawHandle, entry: *mut ThreadEntry) -> i32;
    fn OpenThread(access: u32, inherit: i32, id: u32) -> RawHandle;
    fn ResumeThread(thread: RawHandle) -> u32;
    fn PeekNamedPipe(
        pipe: RawHandle,
        buffer: *mut c_void,
        capacity: u32,
        read: *mut u32,
        available: *mut u32,
        remaining: *mut u32,
    ) -> i32;
}

pub(crate) fn spawn_console(
    program: &OsStr,
    args: &[OsString],
) -> Result<OwnedHandle, TransportError> {
    let program_text = super::command_text(program)?;
    let program_on_path = (Path::new(program).components().count() == 1)
        .then(|| super::find_in_path(program_text))
        .flatten();
    let program = program_on_path.as_deref().map_or(program, Path::as_os_str);
    let program_text = super::command_text(program)?;
    let args = super::command_strings(args)?;
    let line = std::iter::once(program_text)
        .chain(args.iter().map(String::as_str))
        .map(super::windows_arg)
        .collect::<Vec<_>>()
        .join(" ");
    let application: Vec<u16> = program.encode_wide().chain([0]).collect();
    let mut line: Vec<u16> = line.encode_utf16().chain([0]).collect();
    let startup = StartupInfo {
        size: size_of::<StartupInfo>() as u32,
        ..StartupInfo::default()
    };
    let mut info = ProcessInfo::default();
    const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
    // SAFETY: the named executable and writable command line are NUL-terminated.
    // Leaving STARTF_USESTDHANDLES clear lets Windows attach the new console's own streams.
    let created = unsafe {
        CreateProcessW(
            application.as_ptr(),
            line.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_NEW_CONSOLE,
            null(),
            null(),
            &startup,
            &mut info,
        )
    };
    if created == 0 {
        return Err(TransportError::terminal_failed(
            io::Error::last_os_error().to_string(),
        ));
    }
    // SAFETY: successful CreateProcessW transfers both kernel handles to the caller.
    unsafe {
        drop(OwnedHandle::from_raw_handle(info.thread));
        Ok(OwnedHandle::from_raw_handle(info.process))
    }
}

pub(crate) fn console_exited(child: &OwnedHandle) -> io::Result<bool> {
    // SAFETY: owns a valid kernel process handle throughout the non-blocking wait.
    match unsafe { WaitForSingleObject(child.as_raw_handle(), 0) } {
        0 => Ok(true),
        258 => Ok(false),
        _ => Err(io::Error::last_os_error()),
    }
}

#[cfg(test)]
pub(crate) fn wait_for_console(child: &OwnedHandle) -> io::Result<u32> {
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 258;
    let handle = child.as_raw_handle();
    // SAFETY: the caller holds the process handle throughout the wait and cleanup.
    unsafe {
        match WaitForSingleObject(handle, 10_000) {
            WAIT_OBJECT_0 => {
                let mut exit_code = 0;
                if GetExitCodeProcess(handle, &mut exit_code) == 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(exit_code)
                }
            }
            WAIT_TIMEOUT => {
                TerminateProcess(handle, 1);
                WaitForSingleObject(handle, 2_000);
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "test console did not exit",
                ))
            }
            _ => Err(io::Error::last_os_error()),
        }
    }
}

fn owned(handle: RawHandle) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle as isize == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful creation call returned a new, owned kernel handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

pub(super) trait Pipe {
    fn available(&self) -> io::Result<Option<usize>>;
}

impl<T: AsRawHandle> Pipe for T {
    fn available(&self) -> io::Result<Option<usize>> {
        let mut available = 0;
        // SAFETY: the pipe is owned by this runner, which has no pending read. Optional
        // buffers are null and the available count points to writable storage.
        let ready = unsafe {
            PeekNamedPipe(
                self.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &mut available,
                null_mut(),
            )
        };
        if ready != 0 {
            return Ok(Some(available as usize));
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(109 | 232 | 233) => Ok(None), // Pipe closed or disconnected.
            _ => Err(error),
        }
    }
}

pub(super) struct Tree(OwnedHandle);

impl Tree {
    pub(super) fn terminate(&self) {
        // SAFETY: this is our private job handle, which owns only the spawned tree.
        unsafe { TerminateJobObject(self.0.as_raw_handle(), 1) };
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        self.terminate();
    }
}

pub(super) fn spawn(command: &mut Command, allow_handoff: bool) -> io::Result<(Child, Tree)> {
    // SAFETY: default attributes create a private, non-inheritable unnamed job.
    let job = Tree(owned(unsafe { CreateJobObjectW(null(), null()) })?);
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if allow_handoff {
        // Explicit breakaway only for the intended native task/application,
        // never automatic SILENT_BREAKAWAY and never remove KILL_ON_JOB_CLOSE.
        limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_BREAKAWAY_OK;
    }
    // SAFETY: the typed buffer matches the information class. An unexpected
    // host exit closes this private job handle and terminates its processes.
    if unsafe {
        SetInformationJobObject(
            job.0.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    let mut child = command
        .creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED)
        .spawn()?;
    // SAFETY: both handles stay live until assignment completes. No child code has run.
    let assigned =
        unsafe { AssignProcessToJobObject(job.0.as_raw_handle(), child.as_raw_handle()) };
    let started = if assigned == 0 {
        Err(io::Error::last_os_error())
    } else {
        resume_primary(child.id())
    };
    if let Err(error) = started {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    Ok((child, job))
}

fn resume_primary(pid: u32) -> io::Result<()> {
    const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
    const THREAD_SUSPEND_RESUME: u32 = 0x0002;
    // SAFETY: the thread snapshot uses the documented flags and includes every process.
    let snapshot = owned(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) })?;
    let mut entry = ThreadEntry {
        size: size_of::<ThreadEntry>() as u32,
        ..ThreadEntry::default()
    };
    // SAFETY: the handle and correctly sized entry are live for the enumeration. A
    // freshly created suspended process has one thread, which cannot start descendants.
    let mut found = unsafe { Thread32First(snapshot.as_raw_handle(), &mut entry) };
    while found != 0 {
        if entry.owner_pid == pid {
            // SAFETY: this thread belongs to the held child process.
            let thread = owned(unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.thread_id) })?;
            return match unsafe { ResumeThread(thread.as_raw_handle()) } {
                1 => Ok(()),
                u32::MAX => Err(io::Error::last_os_error()),
                _ => Err(io::Error::other("unexpected initial suspend count")),
            };
        }
        entry.size = size_of::<ThreadEntry>() as u32;
        // SAFETY: same live snapshot and entry as Thread32First.
        found = unsafe { Thread32Next(snapshot.as_raw_handle(), &mut entry) };
    }
    Err(io::Error::other(
        "could not find the suspended command thread",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        env, fs,
        process::Stdio,
        thread,
        time::{Duration, Instant},
    };
    use windows_sys::Win32::System::Threading::OpenProcess;

    const MODE: &str = "LF_TRANSPORT_JOB_FIXTURE";
    const MARKER: &str = "LF_TRANSPORT_JOB_MARKER";

    #[test]
    fn job_closes_when_supervisor_is_killed() {
        let fixture = |mode: &str, marker: &Path| {
            let mut cmd = Command::new(env::current_exe().unwrap());
            cmd.args([
                "--exact",
                "process::windows::tests::job_closes_when_supervisor_is_killed",
                "--nocapture",
            ])
            .env(MODE, mode)
            .env(MARKER, marker)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
            cmd
        };
        if let Ok(mode) = env::var(MODE) {
            let marker = std::path::PathBuf::from(env::var_os(MARKER).unwrap());
            match mode.as_str() {
                "leaf" => thread::sleep(Duration::from_secs(20)),
                "supervisor" => {
                    let (child, _tree) = spawn(&mut fixture("leaf", &marker), false).unwrap();
                    fs::write(marker, child.id().to_string()).unwrap();
                    thread::sleep(Duration::from_secs(20));
                }
                _ => panic!("unknown fixture mode"),
            }
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("pid");
        let mut supervisor = fixture("supervisor", &marker)
            .creation_flags(0x0800_0000)
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        let leaf = loop {
            if let Ok(text) = fs::read_to_string(&marker) {
                if let Ok(pid) = text.parse::<u32>() {
                    if let Ok(handle) = owned(unsafe { OpenProcess(0x0010_0000, 0, pid) }) {
                        break handle;
                    }
                }
            }
            assert!(Instant::now() < deadline, "fixture never created its child");
            thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(unsafe { WaitForSingleObject(leaf.as_raw_handle(), 0) }, 258);
        supervisor.kill().unwrap();
        supervisor.wait().unwrap();
        // The supervisor did not run its Tree's destructor.
        assert_eq!(
            unsafe { WaitForSingleObject(leaf.as_raw_handle(), 5000) },
            0
        );
    }
}
