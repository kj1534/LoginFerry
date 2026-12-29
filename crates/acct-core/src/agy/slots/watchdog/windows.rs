//! Put a suspended process into a kill-on-close job before its first instruction.
//! Assigning a running child races with an immediate spawn of a grandchild.
use std::{
    io::{self, IsTerminal},
    mem::size_of,
    os::windows::{
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    process::{Child, Command},
    ptr::{null, null_mut},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
        },
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
            JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
            TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        },
        Threading::{
            GetProcessIdOfThread, OpenThread, ResumeThread, CREATE_NO_WINDOW, CREATE_SUSPENDED,
            THREAD_QUERY_LIMITED_INFORMATION, THREAD_SUSPEND_RESUME,
        },
    },
};

use super::{direct_spawn_error, unconfirmed, RunFailure};

pub(super) struct Tree(OwnedHandle);

impl Tree {
    pub(super) fn spawn(command: &mut Command) -> Result<(Child, Self), RunFailure> {
        // SAFETY: the job is anonymous, private and immediately owned on success.
        let job = unsafe { CreateJobObjectW(null(), null()) };
        if job.is_null() {
            return Err(RunFailure::BeforeSpawn(io::Error::last_os_error().into()));
        }
        let tree = Self(unsafe { OwnedHandle::from_raw_handle(job) });
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: the typed buffer and size correspond to the information class.
        if unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            return Err(RunFailure::BeforeSpawn(io::Error::last_os_error().into()));
        }
        // An explicitly interactive run keeps its existing terminal.
        let console = if io::stdin().is_terminal() {
            0
        } else {
            CREATE_NO_WINDOW
        };
        let mut child = command
            .creation_flags(CREATE_SUSPENDED | console)
            .spawn()
            .map_err(direct_spawn_error)?;
        // SAFETY: both handles are held until after the process has joined the job.
        let attached = unsafe { AssignProcessToJobObject(job, child.as_raw_handle()) };
        let started = if attached == 0 {
            Err(io::Error::last_os_error())
        } else {
            resume(child.id())
        };
        if let Err(error) = started {
            let _ = child.kill();
            let _ = child.wait();
            return Err(RunFailure::MayHaveStarted(unconfirmed(error)));
        }
        Ok((child, tree))
    }

    fn active_count(&self) -> io::Result<u32> {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: the output is valid for the requested information class.
        if unsafe {
            QueryInformationJobObject(
                self.0.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(info.ActiveProcesses)
    }

    pub(super) fn stop(&self, root_finished: bool) -> io::Result<bool> {
        // Query before termination. Allow a short grace for the job accounting
        // of an already exited root to settle; no member has been stopped yet.
        let grace = Instant::now() + Duration::from_millis(100);
        loop {
            if self.active_count()? == 0 {
                return Ok(true);
            }
            if !root_finished || Instant::now() >= grace {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        // A successful root exit is not positive completion when any member
        // of its private Job still needs forced termination.
        // SAFETY: this job only contains the isolated child and its descendants.
        if unsafe { TerminateJobObject(self.0.as_raw_handle(), 124) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let start = Instant::now();
        loop {
            if self.active_count()? == 0 {
                return Ok(false);
            }
            if start.elapsed() > Duration::from_secs(5) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "AGY job still active",
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

// Stable Rust does not expose Child's primary thread handle. A newly created
// suspended process has a single primary thread. Recheck the owner before resume.
fn resume(pid: u32) -> io::Result<()> {
    // SAFETY: retain the snapshot and thread handles while reading their entries.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let snapshot = OwnedHandle::from_raw_handle(snapshot);
        let mut entry = THREADENTRY32 {
            dwSize: size_of::<THREADENTRY32>() as u32,
            ..Default::default()
        };
        let mut ok = Thread32First(snapshot.as_raw_handle(), &mut entry);
        while ok != 0 {
            if entry.th32OwnerProcessID == pid {
                let handle = OpenThread(
                    THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION,
                    0,
                    entry.th32ThreadID,
                );
                if handle.is_null() {
                    return Err(io::Error::last_os_error());
                }
                let handle = OwnedHandle::from_raw_handle(handle);
                if GetProcessIdOfThread(handle.as_raw_handle()) != pid {
                    return Err(io::Error::other("AGY primary thread owner changed"));
                }
                if ResumeThread(handle.as_raw_handle()) != 1 {
                    return Err(io::Error::other("Could not resume suspended AGY process"));
                }
                return Ok(());
            }
            ok = Thread32Next(snapshot.as_raw_handle(), &mut entry);
        }
        Err(io::Error::last_os_error())
    }
}
