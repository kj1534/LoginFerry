//! Put a suspended process into a kill-on-close job before its first instruction.
//! Assigning a running child races with an immediate spawn of a grandchild.
use std::{
    collections::BTreeMap,
    io,
    mem::size_of,
    os::windows::{
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    process::{Child, Command},
    ptr::{null, null_mut},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE},
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
        },
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob,
            JobObjectAssociateCompletionPortInformation, JobObjectBasicAccountingInformation,
            JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
            TerminateJobObject, JOBOBJECT_ASSOCIATE_COMPLETION_PORT,
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        },
        Threading::{
            GetExitCodeProcess, GetProcessId, GetProcessIdOfThread, OpenProcess, OpenThread,
            ResumeThread, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            THREAD_QUERY_LIMITED_INFORMATION, THREAD_SUSPEND_RESUME,
        },
        IO::{CreateIoCompletionPort, GetQueuedCompletionStatus},
    },
};

use super::SpawnFailure;

pub(super) struct Tree(OwnedHandle, Option<Monitor>, Option<bool>);
struct Monitor {
    stop: Arc<AtomicBool>,
    thread: thread::JoinHandle<(usize, bool)>,
}
impl Monitor {
    fn finish(self) -> (usize, bool) {
        self.stop.store(true, Ordering::Release);
        self.thread.join().unwrap_or((0, false))
    }
}
impl Drop for Tree {
    fn drop(&mut self) {
        if let Some(monitor) = self.1.take() {
            let _ = monitor.finish();
        }
    }
}
// Documented JOB_OBJECT_MSG_NEW_PROCESS from Win32 Job completion messages.
const NEW_PROCESS: u32 = 6;
const PORT_KEY: usize = 1;
fn monitor_job(job: usize, port: OwnedHandle, root: u32, stop: Arc<AtomicBool>) -> (usize, bool) {
    let mut observed = BTreeMap::<u32, OwnedHandle>::new();
    let mut known = true;
    let mut drained = 0usize;
    loop {
        let mut message = 0u32;
        let mut key = 0usize;
        let mut value = null_mut();
        let timeout = if stop.load(Ordering::Acquire) {
            drained += 1;
            if drained > 8192 {
                known = false;
                break;
            }
            0
        } else {
            25
        };
        if unsafe {
            GetQueuedCompletionStatus(
                port.as_raw_handle(),
                &mut message,
                &mut key,
                &mut value,
                timeout,
            )
        } == 0
        {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(258) {
                if timeout == 0 {
                    break;
                }
                continue;
            }
            known = false;
            break;
        }
        if key != PORT_KEY {
            known = false;
            continue;
        }
        if message != NEW_PROCESS {
            continue;
        }
        let Ok(pid) = u32::try_from(value as usize) else {
            known = false;
            continue;
        };
        if pid == root || observed.contains_key(&pid) {
            continue;
        }
        if observed.len() >= 4096 {
            known = false;
            continue;
        }
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if handle.is_null() {
            known = false;
            continue;
        }
        let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
        let mut member = 0;
        // The retained process object must still be the actual notified PID in
        // this private Job, not a reused unrelated PID.
        if unsafe { GetProcessId(handle.as_raw_handle()) } != pid
            || unsafe { IsProcessInJob(handle.as_raw_handle(), job as HANDLE, &mut member) } == 0
            || member == 0
        {
            known = false;
            continue;
        }
        observed.insert(pid, handle);
    }
    let all_zero = observed.values().all(|handle| {
        let mut code = 0u32;
        (unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) }) == 0
            && (unsafe { GetExitCodeProcess(handle.as_raw_handle(), &mut code) }) != 0
            && code == 0
    });
    (observed.len(), known && all_zero)
}

impl Tree {
    #[cfg(test)]
    pub(super) fn spawn(command: &mut Command) -> io::Result<(Child, Self)> {
        Self::spawn_tracked(command, false).map_err(SpawnFailure::into_io)
    }

    pub(super) fn spawn_tracked(
        command: &mut Command,
        foreground: bool,
    ) -> Result<(Child, Self), SpawnFailure> {
        // SAFETY: the job is anonymous, private and immediately owned on success.
        let job = unsafe { CreateJobObjectW(null(), null()) };
        if job.is_null() {
            return Err(SpawnFailure::NotStarted(io::Error::last_os_error()));
        }
        let mut tree = Self(unsafe { OwnedHandle::from_raw_handle(job) }, None, None);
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
            return Err(SpawnFailure::NotStarted(io::Error::last_os_error()));
        }
        // Associate the completion port before assigning any process. Windows
        // does not guarantee all notifications, so TotalProcesses at the end
        // must exactly match root plus all retained, verified descendant handles.
        let port = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1) };
        if port.is_null() {
            return Err(SpawnFailure::NotStarted(io::Error::last_os_error()));
        }
        let port = unsafe { OwnedHandle::from_raw_handle(port) };
        let association = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: PORT_KEY as *mut _,
            CompletionPort: port.as_raw_handle(),
        };
        if unsafe {
            SetInformationJobObject(
                job,
                JobObjectAssociateCompletionPortInformation,
                (&association as *const JOBOBJECT_ASSOCIATE_COMPLETION_PORT).cast(),
                size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>() as u32,
            )
        } == 0
        {
            return Err(SpawnFailure::NotStarted(io::Error::last_os_error()));
        }
        // Foreground preserves the caller's console and inherited terminal
        // streams. Both modes suspend before assigning the private Job.
        let flags = CREATE_SUSPENDED | if foreground { 0 } else { CREATE_NO_WINDOW };
        let mut child = command
            .creation_flags(flags)
            .spawn()
            .map_err(SpawnFailure::NotStarted)?;
        // SAFETY: both handles are held until after the process has joined the job.
        let attached = unsafe { AssignProcessToJobObject(job, child.as_raw_handle()) };
        let started = if attached == 0 {
            Err(io::Error::last_os_error())
        } else {
            let stop = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&stop);
            let root = child.id();
            let job_id = job as usize;
            match thread::Builder::new()
                .name("acct-job-observer".into())
                .spawn(move || monitor_job(job_id, port, root, flag))
            {
                Ok(thread) => {
                    tree.1 = Some(Monitor { stop, thread });
                    resume(root)
                }
                Err(error) => Err(error),
            }
        };
        if let Err(error) = started {
            let _ = child.kill();
            let _ = child.wait();
            // Creation succeeded; even though suspension/cleanup makes this
            // conservative, do not authorize grant cancellation as NotStarted.
            return Err(SpawnFailure::Unknown(error));
        }
        Ok((child, tree))
    }

    fn accounting(&self) -> io::Result<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION> {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: private retained Job and correctly sized writable buffer.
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
        Ok(info)
    }
    pub(super) fn is_empty(&self) -> io::Result<bool> {
        Ok(self.accounting()?.ActiveProcesses == 0)
    }
    /// Foreground tasks own all descendants; do not stop a helper merely
    /// because its original wrapper exited.
    pub(super) fn wait_empty(&self) -> io::Result<()> {
        while !self.is_empty()? {
            thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }

    pub(super) fn wait_empty_bounded(&self, timeout: Duration) -> io::Result<bool> {
        let start = Instant::now();
        loop {
            if self.is_empty()? {
                return Ok(true);
            }
            if start.elapsed() >= timeout {
                return Ok(false);
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
    pub(super) fn positive_completion(&mut self) -> io::Result<bool> {
        if let Some(value) = self.2 {
            return Ok(value);
        }
        let accounting = self.accounting()?;
        if accounting.ActiveProcesses != 0 {
            return Ok(false);
        }
        let Some(monitor) = self.1.take() else {
            return Ok(false);
        };
        let (descendants, known) = monitor.finish();
        let positive =
            known && usize::try_from(accounting.TotalProcesses).ok() == descendants.checked_add(1);
        self.2 = Some(positive);
        Ok(positive)
    }

    pub(super) fn stop(&self) -> io::Result<()> {
        let job = self.0.as_raw_handle();
        let start = Instant::now();
        let mut terminated = false;
        loop {
            let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
            // SAFETY: the output is valid for the requested information class.
            if unsafe {
                QueryInformationJobObject(
                    job,
                    JobObjectBasicAccountingInformation,
                    (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                    size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                    null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            if info.ActiveProcesses == 0 {
                return Ok(());
            }
            if !terminated {
                // SAFETY: this private job only contains the owned subprocess tree.
                if unsafe { TerminateJobObject(job, 124) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                terminated = true;
            }
            if start.elapsed() > Duration::from_secs(5) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "background job still active",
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
                    return Err(io::Error::other("background primary thread owner changed"));
                }
                if ResumeThread(handle.as_raw_handle()) != 1 {
                    return Err(io::Error::other(
                        "Could not resume suspended background process",
                    ));
                }
                return Ok(());
            }
            ok = Thread32Next(snapshot.as_raw_handle(), &mut entry);
        }
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs, path::Path, process::Stdio};
    use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject};

    const MODE: &str = "LF_JOB_FIXTURE_MODE";
    const MARKER: &str = "LF_JOB_FIXTURE_MARKER";
    const TEST: &str = "process::windows::tests::owned_job_reaps_descendants";

    fn fixture(mode: &str, marker: &Path) -> Command {
        let mut cmd = Command::new(env::current_exe().unwrap());
        cmd.args(["--exact", TEST, "--nocapture"])
            .env(MODE, mode)
            .env(MARKER, marker)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd
    }

    fn descendant_handle(marker: &Path) -> OwnedHandle {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if let Ok(text) = fs::read_to_string(marker) {
                if let Ok(pid) = text.parse::<u32>() {
                    // SAFETY: only query the synthetic fixture's process handle.
                    let handle = unsafe { OpenProcess(0x0010_0000, 0, pid) };
                    if !handle.is_null() {
                        return unsafe { OwnedHandle::from_raw_handle(handle) };
                    }
                }
            }
            assert!(Instant::now() < deadline, "fixture never created its child");
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    #[allow(clippy::zombie_processes)] // The fixture exits before its child; the owning Job must reap it.
    fn owned_job_reaps_descendants() {
        if let Ok(mode) = env::var(MODE) {
            let marker = std::path::PathBuf::from(env::var_os(MARKER).unwrap());
            if mode == "leaf" {
                thread::sleep(Duration::from_secs(20));
                return;
            }
            if mode == "root" || mode == "root-pipe" {
                let mut command = fixture("leaf", &marker);
                if mode == "root-pipe" {
                    command.stdout(Stdio::inherit());
                }
                let child = command.spawn().unwrap();
                fs::write(marker, child.id().to_string()).unwrap();
                return; // The root exits without waiting for its synthetic helper.
            }
            if mode == "supervisor" {
                let (child, _tree) = Tree::spawn(&mut fixture("leaf", &marker)).unwrap();
                fs::write(marker, child.id().to_string()).unwrap();
                thread::sleep(Duration::from_secs(20));
                return;
            }
            panic!("unknown fixture mode");
        }
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("root-pid");
        let (mut root, tree) = Tree::spawn(&mut fixture("root", &marker)).unwrap();
        let descendant = descendant_handle(&marker);
        assert!(root.wait().unwrap().success());
        // WAIT_TIMEOUT proves the helper survived the root (not already dead).
        assert_eq!(
            unsafe { WaitForSingleObject(descendant.as_raw_handle(), 0) },
            258
        );
        tree.stop().unwrap();
        assert_eq!(
            unsafe { WaitForSingleObject(descendant.as_raw_handle(), 5000) },
            0
        );

        let marker = temp.path().join("pipe-pid");
        thread::scope(|scope| {
            let runner = scope
                .spawn(|| super::super::output(&mut fixture("root-pipe", &marker), "fixture", 2));
            let leaf = descendant_handle(&marker);
            let error = runner.join().unwrap().unwrap_err();
            assert!(error.to_string().contains("timed out"), "{error}");
            assert_eq!(
                unsafe { WaitForSingleObject(leaf.as_raw_handle(), 5000) },
                0
            );
        });

        let marker = temp.path().join("supervisor-pid");
        let mut supervisor = fixture("supervisor", &marker)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        let leaf = descendant_handle(&marker);
        assert_eq!(unsafe { WaitForSingleObject(leaf.as_raw_handle(), 0) }, 258);
        supervisor.kill().unwrap();
        supervisor.wait().unwrap();
        // No Rust Drop or explicit stop ran in the supervisor.
        assert_eq!(
            unsafe { WaitForSingleObject(leaf.as_raw_handle(), 5000) },
            0
        );
    }
}
