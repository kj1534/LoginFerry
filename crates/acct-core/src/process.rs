use std::{
    env,
    ffi::OsStr,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use crate::CoreError;

pub(crate) fn find_program(program: &Path) -> Option<PathBuf> {
    find_program_candidate(program, |path| {
        executable(&path)
            .then(|| std::path::absolute(path).ok())
            .flatten()
    })
}

pub(crate) fn find_unusable_program(program: &Path) -> Option<PathBuf> {
    find_program_candidate(program, |path| unusable_executable(&path).then_some(path))
}

fn find_program_candidate(
    program: &Path,
    select: impl Fn(PathBuf) -> Option<PathBuf>,
) -> Option<PathBuf> {
    let locate = |base: PathBuf| {
        #[cfg(windows)]
        let candidates = ["exe", "cmd", "bat"].map(|ext| base.with_extension(ext));
        #[cfg(unix)]
        let candidates = [base];
        candidates.into_iter().find_map(&select)
    };
    if program.components().count() > 1 {
        return locate(program.to_owned());
    }
    let path = env::var_os("PATH")?;
    env::split_paths(&path)
        .filter(|dir| !dir.as_os_str().is_empty())
        .find_map(|dir| locate(dir.join(program)))
}

pub(crate) fn executable(path: &Path) -> bool {
    executable_metadata(path).unwrap_or(false)
}

pub(crate) fn unusable_executable(path: &Path) -> bool {
    match executable_metadata(path) {
        Ok(executable) => !executable,
        Err(error) => !matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        ),
    }
}

fn executable_metadata(path: &Path) -> io::Result<bool> {
    let meta = fs::metadata(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Ok(meta.is_file() && meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(windows)]
    {
        Ok(meta.is_file())
    }
}

pub(crate) fn command_for(program: &OsStr) -> Command {
    // On Windows std uses cmd.exe for .cmd/.bat files and applies its batch
    // argument escaping. Direct executables bypass the command shell.
    #[cfg(windows)]
    if Path::new(program).extension().is_none() {
        if let Some(program) = find_program(Path::new(program)) {
            return Command::new(program);
        }
    }
    Command::new(program)
}

pub(crate) fn background(command: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
        command.creation_flags(CREATE_NO_WINDOW);
    }
}

/// A user-requested application or continuing task differs from a bounded
/// native query. The trusted local transport grants explicit Windows job
/// breakaway only to this invocation, never to all background commands.
pub(crate) fn background_handoff(command: &mut Command) -> Result<(), CoreError> {
    background(command);
    #[cfg(windows)]
    {
        use std::os::windows::{io::AsRawHandle, process::CommandExt};
        use windows_sys::Win32::{
            Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE},
            System::Threading::{CREATE_BREAKAWAY_FROM_JOB, CREATE_NO_WINDOW},
        };
        if std::env::var_os("LOGIN_FERRY_LOCAL_HANDOFF").as_deref() == Some(OsStr::new("1")) {
            // Do not let an explicitly handed-off native process retain the
            // parent's captured result pipes. Clear inheritance on only the
            // CLI's actual standard handles; do not close or redirect them.
            for handle in [
                std::io::stdin().as_raw_handle(),
                std::io::stdout().as_raw_handle(),
                std::io::stderr().as_raw_handle(),
            ] {
                if !handle.is_null()
                    && handle != INVALID_HANDLE_VALUE
                    && unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } == 0
                {
                    return Err(CoreError::blocked(
                        "Could not prepare the independent native task's standard handles for lifecycle handoff",
                    ));
                }
            }
            command.creation_flags(CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB);
        }
    }
    command.env_remove("LOGIN_FERRY_LOCAL_HANDOFF");
    Ok(())
}

/// A definite pre-target failure is the only case where callers may cancel a
/// newly prepared grant fence. Once process creation/observation becomes
/// ambiguous, callers must retain the fence rather than silently retry.
#[derive(Debug)]
pub(crate) enum SpawnFailure {
    NotStarted(io::Error),
    Unknown(io::Error),
}
impl SpawnFailure {
    #[cfg(any(windows, test))]
    pub(crate) fn into_io(self) -> io::Error {
        match self {
            Self::NotStarted(error) | Self::Unknown(error) => error,
        }
    }
}
mod foreground;
pub(crate) use foreground::{spawn_foreground_owned, OwnedForegroundChild};

mod resume;
pub(crate) use resume::{
    resume_child_identity, resume_group_active, resume_identity_active, resume_prepare_tree,
    resume_self_identity,
};

#[cfg(windows)]
mod windows;

pub(crate) struct ManagedChild {
    child: Child,
    // Managed bounded calls on Linux use the same private supervisor as
    // foreground calls. A group-only probe cannot see a setsid descendant.
    #[cfg(target_os = "linux")]
    supervisor: Option<std::fs::File>,
    #[cfg(target_os = "linux")]
    root_status: Option<std::process::ExitStatus>,
    #[cfg(target_os = "linux")]
    cancellable: bool,
    positive: bool,
    #[cfg(windows)]
    tree: windows::Tree,
}

impl std::ops::Deref for ManagedChild {
    type Target = Child;

    fn deref(&self) -> &Child {
        &self.child
    }
}

impl std::ops::DerefMut for ManagedChild {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}

impl ManagedChild {
    #[cfg(target_os = "linux")]
    pub(crate) fn try_wait(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        use std::os::unix::process::ExitStatusExt;
        if let Some(status) = self.root_status {
            return Ok(Some(status));
        }
        let Some(status) = self.child.try_wait()? else {
            return Ok(None);
        };
        let Some(control) = self.supervisor.as_mut() else {
            return Ok(Some(status));
        };
        // The private supervisor exits only after every adopted descendant is
        // reaped, including a descendant that left the initial process group.
        if !status.success() {
            return Err(io::Error::other("native process completion is unconfirmed"));
        }
        // The supervisor is already reaped: every valid packet must be
        // available now. Never wait for a socket/pipe inherited elsewhere.
        use std::os::fd::AsRawFd;
        let fd = control.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut packet = [0; 7];
        control.read_exact(&mut packet)?;
        if packet[0] != b'R' || packet[5] != b'D' || packet[6] > 1 {
            return Err(io::Error::other("native process completion is unconfirmed"));
        }
        let root = std::process::ExitStatus::from_raw(i32::from_ne_bytes(
            packet[1..5].try_into().unwrap(),
        ));
        self.positive = packet[6] == 1;
        self.root_status = Some(root);
        Ok(Some(root))
    }
    pub(crate) fn stop(&mut self) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.tree.stop()?;
            self.child.wait()?;
        }
        #[cfg(target_os = "linux")]
        if self.cancellable {
            return self.stop_owned_supervisor();
        }
        #[cfg(unix)]
        stop_tree(&mut self.child)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn stop_owned_supervisor(&mut self) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        // The socket identifies the supervisor, not a numeric process ID.
        if self.try_wait()?.is_some() {
            self.positive = false;
            return Ok(());
        }
        let fd = self
            .supervisor
            .as_ref()
            .ok_or_else(|| io::Error::other("Missing cancellation supervisor"))?
            .as_raw_fd();
        let deadline = Instant::now() + Duration::from_millis(2500);
        loop {
            let sent = unsafe {
                libc::send(
                    fd,
                    b"C".as_ptr().cast(),
                    1,
                    libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                )
            };
            if sent == 1 {
                break;
            }
            let error = io::Error::last_os_error();
            if self.try_wait()?.is_some() {
                self.positive = false;
                return Ok(());
            }
            if !matches!(
                error.raw_os_error(),
                Some(libc::EINTR | libc::EAGAIN | libc::EPIPE | libc::ECONNRESET)
            ) {
                return Err(io::Error::other(
                    "native tree cancellation request unconfirmed",
                ));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::other(
                    "native tree cancellation request unconfirmed",
                ));
            }
            thread::sleep(remaining.min(Duration::from_millis(10)));
        }
        loop {
            if self.try_wait()?.is_some() {
                self.positive = false;
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::other(
                    "native tree cleanup unconfirmed after cancellation",
                ));
            }
            thread::sleep(remaining.min(Duration::from_millis(10)));
        }
    }

    /// Wait for the owned tree to become empty without terminating descendants.
    /// Only the dedicated resume worker uses this, never bounded probes.
    pub(crate) fn wait_resume_tree(&mut self) -> io::Result<std::process::ExitStatus> {
        #[cfg(windows)]
        {
            let status = self.child.wait()?;
            self.tree.wait_empty()?;
            self.positive = self.tree.positive_completion()?;
            Ok(status)
        }
        #[cfg(target_os = "linux")]
        {
            loop {
                if let Some(status) = self.try_wait()? {
                    return Ok(status);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        Err(io::Error::other("owned resume tree unavailable"))
    }

    // A bounded probe cannot report a successful root result while an
    // owned helper may still be active. Never signal a Unix process group
    // after its root has been reaped (the numeric group can be reused).
    pub(crate) fn finish(&mut self) -> io::Result<()> {
        #[cfg(windows)]
        {
            if !self.tree.wait_empty_bounded(Duration::from_secs(2))? {
                self.tree.stop()?;
                return Err(io::Error::other(
                    "bounded native process left an active descendant",
                ));
            }
            self.positive = self.tree.positive_completion()?;
        }
        #[cfg(target_os = "linux")]
        if self.supervisor.is_some() {
            return self
                .try_wait()?
                .map(|_| ())
                .ok_or_else(|| io::Error::other("owned native tree has not stopped"));
        }
        #[cfg(unix)]
        {
            if self.child.try_wait()?.is_none() {
                return Err(io::Error::other("bounded native process has not exited"));
            }
            let had_helper = group_exists(self.child.id())?;
            wait_group_empty(self.child.id(), Duration::from_secs(2))?;
            self.positive = !had_helper;
        }
        Ok(())
    }
    /// Separate from root success and actual tree stop: unobserved or abnormal
    /// relevant descendant outcome never authorizes releasing a managed grant.
    pub(crate) fn positive_completion(&self) -> bool {
        self.positive
    }
}

#[cfg(any(windows, test))]
pub(crate) fn spawn_background(command: &mut Command) -> io::Result<ManagedChild> {
    spawn_background_tracked(command).map_err(SpawnFailure::into_io)
}
pub(crate) fn spawn_background_tracked(
    command: &mut Command,
) -> Result<ManagedChild, SpawnFailure> {
    #[cfg(windows)]
    {
        let (child, tree) = windows::Tree::spawn_tracked(command, false)?;
        Ok(ManagedChild {
            child,
            tree,
            positive: false,
        })
    }
    #[cfg(unix)]
    {
        background(command);
        Ok(ManagedChild {
            child: command.spawn().map_err(SpawnFailure::NotStarted)?,
            #[cfg(target_os = "linux")]
            supervisor: None,
            #[cfg(target_os = "linux")]
            root_status: None,
            #[cfg(target_os = "linux")]
            cancellable: false,
            positive: false,
        })
    }
}

/// Bounded scheduler capture owns its Linux process tree even when a wrapper
/// exits before descendants or they create their own sessions.
pub(crate) fn spawn_background_cancellable(
    command: &mut Command,
) -> Result<ManagedChild, SpawnFailure> {
    #[cfg(target_os = "linux")]
    {
        background(command);
        let (child, control) = foreground::linux::spawn_cancellable(command)?;
        Ok(ManagedChild {
            child,
            supervisor: Some(control),
            root_status: None,
            cancellable: true,
            positive: false,
        })
    }
    #[cfg(not(target_os = "linux"))]
    spawn_background_tracked(command)
}

/// Only callers which require positive native process-tree evidence use this
/// stricter bounded path. Legacy subprocess/capture dispatch is unchanged.
pub(crate) fn spawn_background_evidenced(
    command: &mut Command,
) -> Result<ManagedChild, SpawnFailure> {
    #[cfg(windows)]
    {
        spawn_background_tracked(command)
    }
    #[cfg(target_os = "linux")]
    {
        background(command);
        let (child, control) = foreground::linux::spawn(command)?;
        Ok(ManagedChild {
            child,
            supervisor: Some(control),
            root_status: None,
            #[cfg(target_os = "linux")]
            cancellable: false,
            positive: false,
        })
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let _ = command;
        Err(SpawnFailure::NotStarted(io::Error::new(
            io::ErrorKind::Unsupported,
            "bounded native process-tree evidence is unavailable",
        )))
    }
}

#[cfg(unix)]
fn group_exists(group: u32) -> io::Result<bool> {
    let group = i32::try_from(group)
        .ok()
        .filter(|v| *v > 0)
        .ok_or_else(|| io::Error::other("invalid owned process group"))?;
    // SAFETY: signal zero only observes, never terminates by numeric ID.
    if unsafe { libc::kill(-group, 0) } == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        Ok(false)
    } else {
        Err(error)
    }
}
#[cfg(unix)]
fn wait_group_empty(group: u32, timeout: Duration) -> io::Result<()> {
    let start = Instant::now();
    loop {
        if !group_exists(group)? {
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(io::Error::other(
                "bounded native process group remains active or cannot be confirmed stopped",
            ));
        }
        thread::sleep(Duration::from_millis(20));
    }
}
#[cfg(unix)]
pub(crate) fn stop_tree(child: &mut Child) -> io::Result<()> {
    // A private group can be signalled only while the original root PID is
    // still reserved by this unreaped Child. After try_wait has reaped it,
    // observe the group without sending any signal to a possibly reused ID.
    let group = child.id();
    if child.try_wait()?.is_none() {
        let pid = i32::try_from(group)
            .ok()
            .filter(|v| *v > 0)
            .ok_or_else(|| io::Error::other("invalid owned process group"))?;
        if unsafe { libc::kill(-pid, libc::SIGKILL) } != 0
            && io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
        {
            return Err(io::Error::last_os_error());
        }
        // The unreaped child reserves its PID; std Child.kill targets it only.
        match child.kill() {
            Ok(()) => {}
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {}
            Err(error) => return Err(error),
        }
        child.wait()?;
    }
    wait_group_empty(group, Duration::from_secs(5))
}

pub(crate) fn output(
    command: &mut Command,
    label: &str,
    timeout_secs: u64,
) -> Result<(bool, Vec<u8>), CoreError> {
    capture_output(command, label, timeout_secs, false, false)
        .map(|(success, stdout, _, _)| (success, stdout))
}

pub(crate) fn output_with_stderr(
    command: &mut Command,
    label: &str,
    timeout_secs: u64,
) -> Result<(bool, Vec<u8>, Vec<u8>), CoreError> {
    capture_output(command, label, timeout_secs, true, false)
        .map(|(success, stdout, stderr, _)| (success, stdout, stderr))
}

pub(crate) fn output_with_stderr_evidenced(
    command: &mut Command,
    label: &str,
    timeout_secs: u64,
) -> Result<(bool, Vec<u8>, Vec<u8>, bool), CoreError> {
    capture_output(command, label, timeout_secs, true, true)
}

fn capture_output(
    command: &mut Command,
    label: &str,
    timeout_secs: u64,
    capture_stderr: bool,
    require_tree_evidence: bool,
) -> Result<(bool, Vec<u8>, Vec<u8>, bool), CoreError> {
    let start = Instant::now();
    let timeout = Duration::from_secs(timeout_secs);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(if capture_stderr {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let start_result = if require_tree_evidence {
        spawn_background_evidenced(command)
    } else {
        spawn_background_tracked(command)
    };
    let mut child = start_result.map_err(|failure| match failure {
        SpawnFailure::NotStarted(error) => {
            CoreError::ProviderNotStarted(format!("Could not start {label}: {error}"))
        }
        SpawnFailure::Unknown(error) if require_tree_evidence => {
            CoreError::RecoveryRequired(format!("Could not confirm start of {label}: {error}"))
        }
        SpawnFailure::Unknown(_) => {
            CoreError::CommandFailed(format!("Could not confirm start of {label}"))
        }
    })?;
    let mut out = child.stdout.take();
    let mut err = child.stderr.take();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let result = (|| {
        loop {
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Err(CoreError::CommandFailed(format!("{label} timed out")));
            }
            // Service both pipes on every pass, including while the process is
            // exiting. No detached reader can outlive a timed-out invocation.
            let progress =
                drain(&mut out, &mut stdout, label)? | drain(&mut err, &mut stderr, label)?;
            if out.is_none() && err.is_none() {
                if let Some(status) = child.try_wait()? {
                    return Ok((status.success(), stdout, stderr));
                }
            }
            if !progress {
                thread::sleep(remaining.min(Duration::from_millis(5)));
            }
        }
    })();
    if result.is_err() {
        child.stop()?;
    } else {
        child.finish()?;
    }
    result.map(|(success, stdout, stderr)| (success, stdout, stderr, child.positive_completion()))
}

fn drain<P: Read + Pipe>(
    pipe: &mut Option<P>,
    bytes: &mut Vec<u8>,
    label: &str,
) -> Result<bool, CoreError> {
    let Some(reader) = pipe else { return Ok(false) };
    let mut buf = [0; 8192];
    match read_ready(reader, &mut buf)? {
        None => return Ok(false),
        Some(0) => *pipe = None,
        Some(n) if bytes.len() + n <= 4 * 1024 * 1024 => bytes.extend_from_slice(&buf[..n]),
        Some(_) => {
            return Err(CoreError::CommandFailed(format!(
                "{label} output exceeds 4 MiB"
            )));
        }
    }
    Ok(true)
}

/// None means no data yet. Some(0) is EOF. Each pipe has exactly one reader.
pub(crate) fn read_ready<P: Read + Pipe>(
    pipe: &mut P,
    buf: &mut [u8],
) -> io::Result<Option<usize>> {
    let Some(available) = pipe.available()? else {
        return Ok(Some(0));
    };
    let count = available.min(buf.len());
    if count == 0 {
        return Ok(None);
    }
    match pipe.read(&mut buf[..count]) {
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(None),
        result => result.map(Some),
    }
}

pub(crate) trait Pipe {
    fn available(&self) -> io::Result<Option<usize>>;
}

#[cfg(windows)]
impl<T: std::os::windows::io::AsRawHandle> Pipe for T {
    fn available(&self) -> io::Result<Option<usize>> {
        use std::ptr::null_mut;
        use windows_sys::Win32::System::Pipes::PeekNamedPipe;
        let mut bytes = 0;
        // SAFETY: this process owns the pipe. Only the count is requested.
        if unsafe {
            PeekNamedPipe(
                self.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &mut bytes,
                null_mut(),
            )
        } != 0
        {
            return Ok(Some(bytes as usize));
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(109 | 232 | 233) => Ok(None),
            _ => Err(error),
        }
    }
}

#[cfg(unix)]
impl<T: std::os::fd::AsRawFd> Pipe for T {
    fn available(&self) -> io::Result<Option<usize>> {
        let mut fd = libc::pollfd {
            fd: self.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: fd refers to the only reader and is valid during poll.
        match unsafe { libc::poll(&mut fd, 1, 0) } {
            0 => Ok(Some(0)),
            1 => Ok(Some(usize::MAX)),
            _ => {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    Ok(Some(0))
                } else {
                    Err(error)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drains_both_streams_and_enforces_the_per_stream_limit() {
        const MODE: &str = "ACCT_TEST_PIPE_SIZE";
        if let Ok(bytes) = env::var(MODE) {
            use std::io::Write;
            let payload = vec![b'x'; bytes.parse::<usize>().unwrap()];
            io::stderr().write_all(&payload).unwrap();
            io::stdout().write_all(&payload).unwrap();
            return;
        }
        let run = |bytes: usize| {
            let mut command = Command::new(env::current_exe().unwrap());
            command.env(MODE, bytes.to_string()).args([
                "--exact",
                "process::tests::drains_both_streams_and_enforces_the_per_stream_limit",
                "--nocapture",
            ]);
            output_with_stderr(&mut command, "fixture", 10)
        };
        let (ok, stdout, stderr) = run(128 * 1024).unwrap();
        assert!(ok);
        assert!(stdout.len() >= 128 * 1024 && stderr.len() >= 128 * 1024);
        let error = run(4 * 1024 * 1024 + 1).unwrap_err();
        assert!(error.to_string().contains("exceeds 4 MiB"));
    }
}
