//! Owned foreground process boundary. Keep interactive terminal semantics while
//! waiting for the actual native process tree, not just a wrapper or its pipes.
use super::SpawnFailure;
use std::{
    io,
    process::{Child, Command, ExitStatus},
};

pub(crate) struct OwnedForegroundChild {
    child: Child,
    #[cfg(windows)]
    tree: super::windows::Tree,
    #[cfg(target_os = "linux")]
    control: std::fs::File,
    root_status: Option<ExitStatus>,
    remaining_complete: bool,
    positive: bool,
}
impl std::ops::Deref for OwnedForegroundChild {
    type Target = Child;
    fn deref(&self) -> &Child {
        &self.child
    }
}
impl std::ops::DerefMut for OwnedForegroundChild {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}
impl OwnedForegroundChild {
    /// Native root status, not the supervisor's result. Call wait_remaining
    /// even after a reported nonzero root exit or captured-stream error.
    pub(crate) fn wait_root(&mut self) -> io::Result<ExitStatus> {
        if let Some(status) = self.root_status {
            return Ok(status);
        }
        #[cfg(windows)]
        let status = self.child.wait()?;
        #[cfg(target_os = "linux")]
        let status = {
            use std::{io::Read, os::unix::process::ExitStatusExt};
            let mut packet = [0u8; 5];
            if let Err(error) = self.control.read_exact(&mut packet) {
                if error.kind() == io::ErrorKind::UnexpectedEof {
                    let _ = self.child.wait();
                }
                return Err(error);
            }
            if packet[0] != b'R' {
                return Err(io::Error::other(
                    "native root process status is unconfirmed",
                ));
            }
            ExitStatus::from_raw(i32::from_ne_bytes(
                packet[1..].try_into().expect("fixed root status"),
            ))
        };
        #[cfg(not(any(windows, target_os = "linux")))]
        let status: ExitStatus = return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "owned native process tree unavailable",
        ));
        #[allow(unreachable_code)]
        {
            self.root_status = Some(status);
            Ok(status)
        }
    }
    /// Wait naturally for every owned descendant to finish. No numeric PID or
    /// group kill, and no whole-process success claim from wrapper exit alone.
    pub(crate) fn wait_remaining(&mut self) -> io::Result<()> {
        if self.remaining_complete {
            return Ok(());
        }
        self.wait_root()?;
        #[cfg(windows)]
        {
            self.tree.wait_empty()?;
            self.positive = self.tree.positive_completion()?;
        }
        #[cfg(target_os = "linux")]
        {
            use std::io::Read;
            let mut done = [0u8; 2];
            if let Err(error) = self.control.read_exact(&mut done) {
                if error.kind() == io::ErrorKind::UnexpectedEof {
                    let _ = self.child.wait();
                }
                return Err(error);
            }
            if done[0] != b'D' || done[1] > 1 || !self.child.wait()?.success() {
                return Err(io::Error::other(
                    "native descendant completion is unconfirmed",
                ));
            }
            self.positive = done[1] == 1;
        }
        self.remaining_complete = true;
        Ok(())
    }
    /// True only after full tree stop and all observable descendant exits
    /// were successful. The direct root status is separate; cooperative
    /// children reaped by the native root itself are represented by its status.
    pub(crate) fn positive_completion(&self) -> bool {
        self.remaining_complete && self.positive
    }
}

/// One-shot Command: after a Linux spawn attempt its pre-exec boundary cannot
/// be reused. Build a new Command for an explicitly new operation. Child deref
/// exposes stdio handles; on Linux Child.id/wait refer to the supervisor, so
/// callers must use wait_root and wait_remaining for native status.
pub(crate) fn spawn_foreground_owned(
    command: &mut Command,
) -> Result<OwnedForegroundChild, SpawnFailure> {
    #[cfg(windows)]
    {
        let (child, tree) = super::windows::Tree::spawn_tracked(command, true)?;
        Ok(OwnedForegroundChild {
            child,
            tree,
            root_status: None,
            remaining_complete: false,
            positive: false,
        })
    }
    #[cfg(target_os = "linux")]
    {
        let (child, control) = linux::spawn(command)?;
        Ok(OwnedForegroundChild {
            child,
            control,
            root_status: None,
            remaining_complete: false,
            positive: false,
        })
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = command;
        Err(SpawnFailure::NotStarted(io::Error::new(
            io::ErrorKind::Unsupported,
            "owned foreground process tree unavailable on this platform",
        )))
    }
}

#[cfg(target_os = "linux")]
pub(super) mod linux {
    use super::*;
    use std::{
        fs::File,
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::process::CommandExt,
        },
        sync::{
            atomic::{AtomicI32, Ordering},
            Arc,
        },
    };

    /// The acct process may be multithreaded or have unrelated children. Never
    /// install a process-global subreaper there. Instead, the std Command fork
    /// enters this dedicated, one-target supervisor before the actual exec.
    /// Only async-signal-safe syscalls run between fork and exec/_exit. The
    /// original target keeps cwd, streams, env, argv and the existing tty PGID.
    pub(in crate::process) fn spawn(command: &mut Command) -> Result<(Child, File), SpawnFailure> {
        spawn_inner(command, false)
    }
    pub(in crate::process) fn spawn_cancellable(
        command: &mut Command,
    ) -> Result<(Child, File), SpawnFailure> {
        spawn_inner(command, true)
    }
    fn spawn_inner(
        command: &mut Command,
        cancellable: bool,
    ) -> Result<(Child, File), SpawnFailure> {
        if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
            return Err(SpawnFailure::NotStarted(io::Error::new(
                io::ErrorKind::Unsupported,
                "owned foreground process ABI unavailable",
            )));
        }
        // A no-op high FD range is a capability probe, never closes a real FD.
        // We require close_range to close std's private exec-error pipe in the
        // supervisor without guessing its number or leaking other inherited FDs.
        if unsafe { libc::syscall(libc::SYS_close_range, u32::MAX, u32::MAX, 0u32) } != 0 {
            return Err(SpawnFailure::NotStarted(io::Error::last_os_error()));
        }
        let mut fds = [-1; 2];
        let channel_result = unsafe {
            if cancellable {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                    0,
                    fds.as_mut_ptr(),
                )
            } else {
                libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC)
            }
        };
        if channel_result != 0 {
            return Err(SpawnFailure::NotStarted(io::Error::last_os_error()));
        }
        // SAFETY: pipe2 gave two new descriptors, each owned exactly once.
        let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        if fds[0] < 3 || fds[1] < 3 {
            return Err(SpawnFailure::NotStarted(io::Error::other(
                "foreground control pipe requires ordinary standard handles",
            )));
        }
        let control = Arc::new(AtomicI32::new(write.as_raw_fd()));
        let child_control = Arc::clone(&control);
        // SAFETY: closure only reads one lock-free atomic and calls the
        // allocation-free fork boundary below. It cannot touch caller state.
        unsafe {
            command.pre_exec(move || {
                let fd = child_control.load(Ordering::Relaxed);
                if fd < 3 {
                    return Err(io::Error::from_raw_os_error(libc::EINVAL));
                }
                supervisor(fd, cancellable)
            });
        }
        let result = command.spawn();
        // A Command retains pre_exec closures; make this one invalid before
        // dropping its descriptor, so accidental reuse cannot act on a reused FD.
        control.store(-1, Ordering::Relaxed);
        drop(write);
        result
            .map(|child| (child, File::from(read)))
            .map_err(|error| {
                // std's fork/exec error handshake supplies an OS errno for a
                // definite pre-target failure. An unexpected protocol/status
                // error is not permission to cancel a possibly used grant.
                match error.raw_os_error() {
                    Some(
                        libc::ENOENT
                        | libc::ENOTDIR
                        | libc::EACCES
                        | libc::ENOEXEC
                        | libc::ENOMEM
                        | libc::E2BIG
                        | libc::EAGAIN
                        | libc::EINVAL
                        | libc::EPERM
                        | libc::ETXTBSY
                        | libc::EMFILE
                        | libc::ENFILE
                        | libc::ENOSYS,
                    ) => SpawnFailure::NotStarted(error),
                    _ => SpawnFailure::Unknown(error),
                }
            })
    }

    // SAFETY: only run in the single-threaded fork child of std Command. No
    // allocation, Rust locks, user code, or unwinding in the supervisor branch.
    unsafe fn supervisor(fd: i32, cancellable: bool) -> io::Result<()> {
        if unsafe {
            libc::prctl(
                libc::PR_SET_CHILD_SUBREAPER,
                1 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // The dedicated supervisor must be able to reap children even if the
        // caller had SIGCHLD ignored/SA_NOCLDWAIT. Restore the original action
        // and mask in the target before its normal exec. Block tty interrupt
        // signals across clone to avoid losing the supervisor in the setup gap.
        let mut old_chld = unsafe { std::mem::zeroed::<libc::sigaction>() };
        let mut default_chld = unsafe { std::mem::zeroed::<libc::sigaction>() };
        default_chld.sa_sigaction = libc::SIG_DFL;
        let mut blocked = unsafe { std::mem::zeroed::<libc::sigset_t>() };
        let mut old_mask = unsafe { std::mem::zeroed::<libc::sigset_t>() };
        unsafe {
            libc::sigemptyset(&mut default_chld.sa_mask);
            libc::sigemptyset(&mut blocked);
            libc::sigaddset(&mut blocked, libc::SIGINT);
            libc::sigaddset(&mut blocked, libc::SIGQUIT);
            libc::sigaddset(&mut blocked, libc::SIGPIPE);
            if libc::sigaction(libc::SIGCHLD, &default_chld, &mut old_chld) != 0
                || libc::sigprocmask(libc::SIG_BLOCK, &blocked, &mut old_mask) != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        // Verify the proc namespace and PIDFD cancellation APIs on a harmless
        // direct child before any real target can start.
        if cancellable && !unsafe { probe_cancellation() } {
            return Err(io::Error::from_raw_os_error(libc::ENOSYS));
        }
        let mut gate = [-1; 2];
        if cancellable {
            if unsafe { libc::pipe2(gate.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if gate[0] < 3 || gate[1] < 3 || !unsafe { probe_bootstrap(fd, gate[1], &old_mask) } {
                unsafe {
                    libc::close(gate[0]);
                    libc::close(gate[1]);
                }
                return Err(io::Error::from_raw_os_error(libc::ENOSYS));
            }
        }
        // Raw clone(SIGCHLD, null stack/other arguments) is fork semantics on
        // Linux x86_64/aarch64 without invoking potentially unsafe atfork hooks
        // inherited from the already-forked multithreaded application.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        let root = unsafe {
            libc::syscall(
                libc::SYS_clone,
                libc::SIGCHLD as libc::c_ulong,
                0usize,
                0usize,
                0usize,
                0usize,
            )
        } as libc::pid_t;
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let root = -1;
        if root < 0 {
            let error = io::Error::last_os_error();
            if cancellable {
                unsafe {
                    libc::close(gate[0]);
                    libc::close(gate[1]);
                }
            }
            return Err(error);
        }
        if root == 0 {
            // Real native target: std resumes its unchanged normal exec path.
            unsafe {
                libc::close(fd);
                if cancellable {
                    libc::close(gate[1]);
                    let allowed = await_gate(gate[0]);
                    libc::close(gate[0]);
                    if !allowed {
                        return Err(io::Error::from_raw_os_error(libc::ENOSYS));
                    }
                }
                if libc::sigaction(libc::SIGCHLD, &old_chld, std::ptr::null_mut()) != 0
                    || libc::sigprocmask(libc::SIG_SETMASK, &old_mask, std::ptr::null_mut()) != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            return Ok(());
        }
        if cancellable {
            // The real target cannot reach exec until the supervisor has
            // released every inherited descriptor (including std's hidden
            // handshake) and restored its mask. On failure the gate remains
            // closed to execution; reap the never-started target.
            if !unsafe { setup_cancellable_supervisor(fd, gate[1], &old_mask) } {
                unsafe { abort_bootstrap(root, gate[1]) };
            }
            if !unsafe { release_gate(gate[1]) } {
                unsafe { abort_bootstrap(root, gate[1]) };
            }
            unsafe {
                libc::close(gate[1]);
                supervise_cancellable(fd, root);
            }
        }
        // Dedicated supervisor: do not hold tty, output pipes or std's hidden
        // spawn acknowledgement pipe. Actual exec failure still travels via
        // that pipe from the real target, not through this control channel.
        unsafe {
            libc::signal(libc::SIGINT, libc::SIG_IGN);
            libc::signal(libc::SIGQUIT, libc::SIG_IGN);
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
            if libc::sigprocmask(libc::SIG_SETMASK, &old_mask, std::ptr::null_mut()) != 0 {
                libc::_exit(125);
            }
            libc::close(0);
            libc::close(1);
            libc::close(2);
            if (fd > 3 && libc::syscall(libc::SYS_close_range, 3u32, (fd - 1) as u32, 0u32) != 0)
                || libc::syscall(libc::SYS_close_range, (fd as u32) + 1, u32::MAX, 0u32) != 0
            {
                libc::_exit(125);
            }
        }
        let mut root_reported = false;
        let mut descendants_ok = true;
        loop {
            let mut status = 0;
            let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
            if pid == root && (libc::WIFEXITED(status) || libc::WIFSIGNALED(status)) {
                let bytes = status.to_ne_bytes();
                let packet = [b'R', bytes[0], bytes[1], bytes[2], bytes[3]];
                root_reported = unsafe { write_packet(fd, &packet) };
            } else if pid > 0 && pid != root {
                if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
                    descendants_ok = false;
                }
            } else if pid < 0 {
                let errno = unsafe { *libc::__errno_location() };
                if errno == libc::EINTR {
                    continue;
                }
                if errno == libc::ECHILD
                    && root_reported
                    && unsafe { write_packet(fd, &[b'D', u8::from(descendants_ok)]) }
                {
                    unsafe {
                        libc::_exit(0);
                    }
                }
                unsafe {
                    libc::_exit(125);
                }
            }
        }
    }
    // Close exactly the same three possible ranges in both the disposable
    // probe and the real supervisor. Keep only control and gate writer.
    unsafe fn setup_cancellable_supervisor(
        control: i32,
        gate: i32,
        old_mask: &libc::sigset_t,
    ) -> bool {
        let lo = control.min(gate) as u32;
        let hi = control.max(gate) as u32;
        unsafe {
            if libc::signal(libc::SIGINT, libc::SIG_IGN) == libc::SIG_ERR
                || libc::signal(libc::SIGQUIT, libc::SIG_IGN) == libc::SIG_ERR
                || libc::signal(libc::SIGPIPE, libc::SIG_IGN) == libc::SIG_ERR
            {
                return false;
            }
            libc::close(0);
            libc::close(1);
            libc::close(2);
            if (lo > 3 && libc::syscall(libc::SYS_close_range, 3u32, lo - 1, 0u32) != 0)
                || (hi > lo + 1 && libc::syscall(libc::SYS_close_range, lo + 1, hi - 1, 0u32) != 0)
                || libc::syscall(libc::SYS_close_range, hi + 1, u32::MAX, 0u32) != 0
            {
                return false;
            }
            libc::sigprocmask(libc::SIG_SETMASK, old_mask, std::ptr::null_mut()) == 0
        }
    }

    unsafe fn probe_bootstrap(control: i32, gate: i32, old_mask: &libc::sigset_t) -> bool {
        let probe = unsafe {
            libc::syscall(
                libc::SYS_clone,
                libc::SIGCHLD as libc::c_ulong,
                0usize,
                0usize,
                0usize,
                0usize,
            )
        } as libc::pid_t;
        if probe < 0 {
            return false;
        }
        if probe == 0 {
            let ok = unsafe { setup_cancellable_supervisor(control, gate, old_mask) };
            unsafe { libc::_exit(if ok { 0 } else { 125 }) };
        }
        let mut status = 0;
        loop {
            let pid = unsafe { libc::waitpid(probe, &mut status, 0) };
            if pid == probe {
                return libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
            }
            if pid < 0 && unsafe { *libc::__errno_location() } == libc::EINTR {
                continue;
            }
            return false;
        }
    }

    unsafe fn await_gate(fd: i32) -> bool {
        let mut value = 0u8;
        loop {
            let n = unsafe { libc::read(fd, (&mut value as *mut u8).cast(), 1) };
            if n == 1 {
                return value == b'G';
            }
            if n < 0 && unsafe { *libc::__errno_location() } == libc::EINTR {
                continue;
            }
            return false;
        }
    }
    unsafe fn release_gate(fd: i32) -> bool {
        loop {
            let n = unsafe { libc::write(fd, b"G".as_ptr().cast(), 1) };
            if n == 1 {
                return true;
            }
            if n < 0 && unsafe { *libc::__errno_location() } == libc::EINTR {
                continue;
            }
            return false;
        }
    }
    unsafe fn abort_bootstrap(root: libc::pid_t, gate: i32) -> ! {
        // No G was sent: the direct child cannot have entered native exec.
        // Closing the writer causes it to reject the gate; SIGKILL also
        // reaches this exact reserved PID if it is still blocked.
        unsafe {
            libc::close(gate);
            libc::kill(root, libc::SIGKILL);
        }
        loop {
            let mut status = 0;
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG | libc::__WALL) };
            if pid < 0 && unsafe { *libc::__errno_location() } == libc::ECHILD {
                // Releasing the supervisor now also releases even a hidden
                // std handshake FD left by a failed close_range.
                unsafe { libc::_exit(125) };
            }
            if pid <= 0 {
                unsafe { libc::poll(std::ptr::null_mut(), 0, 20) };
            }
        }
    }

    // Dedicated cancellation path for bounded scheduling commands. Only this
    // supervisor reaps its children. PIDFD + waitid verifies actual child
    // ownership, even if the proc mount uses a different PID namespace.
    unsafe fn kill_child(pid: libc::pid_t) -> bool {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) } as i32;
        if fd < 0 {
            return false;
        }
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let killed = unsafe {
            libc::waitid(
                libc::P_PIDFD,
                fd as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT | libc::__WALL,
            ) == 0
                && libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd,
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0u32,
                ) == 0
        };
        unsafe { libc::close(fd) };
        killed
    }

    fn decimal(bytes: &[u8]) -> Option<i32> {
        if bytes.is_empty() {
            return None;
        }
        bytes.iter().try_fold(0i32, |n, b| {
            if b.is_ascii_digit() {
                n.checked_mul(10)?.checked_add(i32::from(*b - b'0'))
            } else {
                None
            }
        })
    }

    unsafe fn proc_namespace_matches() -> bool {
        let mut path = [0u8; 128];
        let n = unsafe {
            libc::readlink(
                c"/proc/thread-self".as_ptr(),
                path.as_mut_ptr().cast(),
                path.len(),
            )
        };
        if n <= 0 || n as usize >= path.len() {
            return false;
        }
        let mut parts = path[..n as usize].split(|b| *b == b'/');
        let pid = parts.next().and_then(decimal);
        let task = parts.next();
        let tid = parts.next().and_then(decimal);
        pid == Some(unsafe { libc::getpid() })
            && task == Some(b"task")
            && tid == Some(unsafe { libc::gettid() })
            && parts.next().is_none()
    }

    // When probing, find our harmless direct child without killing it through
    // the listing. When cancelling, kill only PIDFD-verified direct children.
    unsafe fn scan_children(probe: Option<i32>) -> bool {
        let fd = unsafe {
            libc::open(
                c"/proc/thread-self/children".as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return false;
        }
        // The kernel's children listing may omit concurrently exiting children.
        // It is a hint only; repeat, reap, and trust only waitpid(ECHILD).
        let mut pid = 0i32;
        let mut found = false;
        let mut buf = [0u8; 4096];
        let mut visit = |pid| {
            if pid > 0 {
                if let Some(expected) = probe {
                    found |= pid == expected;
                } else {
                    unsafe { kill_child(pid) };
                }
            }
        };
        for _ in 0..16 {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n == 0 {
                visit(pid);
                break;
            }
            if n < 0 {
                break;
            }
            for byte in &buf[..n as usize] {
                match *byte {
                    b'0'..=b'9' if pid >= 0 => {
                        pid = pid
                            .checked_mul(10)
                            .and_then(|p| p.checked_add(i32::from(*byte - b'0')))
                            .unwrap_or(-1);
                    }
                    b' ' | b'\n' | b'\t' => {
                        visit(pid);
                        pid = 0;
                    }
                    _ => pid = -1,
                }
            }
        }
        unsafe { libc::close(fd) };
        found
    }

    unsafe fn probe_cancellation() -> bool {
        if !unsafe { proc_namespace_matches() } {
            return false;
        }
        let mut fds = [-1; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return false;
        }
        let probe = unsafe {
            libc::syscall(
                libc::SYS_clone,
                libc::SIGCHLD as libc::c_ulong,
                0usize,
                0usize,
                0usize,
                0usize,
            )
        } as libc::pid_t;
        if probe == 0 {
            unsafe { libc::close(fds[1]) };
            let mut byte = 0u8;
            loop {
                let n = unsafe { libc::read(fds[0], (&mut byte as *mut u8).cast(), 1) };
                if n >= 0 || unsafe { *libc::__errno_location() } != libc::EINTR {
                    unsafe { libc::_exit(1) };
                }
            }
        }
        unsafe { libc::close(fds[0]) };
        if probe < 0 {
            unsafe { libc::close(fds[1]) };
            return false;
        }
        let can_list = unsafe { scan_children(Some(probe)) };
        let can_kill = unsafe { kill_child(probe) };
        // If signals were denied, EOF releases the harmless probe anyway.
        unsafe { libc::close(fds[1]) };
        let mut status = 0;
        loop {
            let rc = unsafe { libc::waitpid(probe, &mut status, 0) };
            if rc == probe {
                return can_list
                    && can_kill
                    && libc::WIFSIGNALED(status)
                    && libc::WTERMSIG(status) == libc::SIGKILL;
            }
            if rc < 0 && unsafe { *libc::__errno_location() } == libc::EINTR {
                continue;
            }
            return false;
        }
    }

    unsafe fn supervise_cancellable(fd: i32, root: libc::pid_t) -> ! {
        let mut root_reaped = false;
        let mut root_reported = false;
        let mut descendants_ok = true;
        let mut cancelled = false;
        loop {
            // Nonblocking control receive, no signal handler or reused PGID.
            // Closure of the parent's endpoint is also a cancellation request.
            if !cancelled {
                let mut byte = 0u8;
                let n =
                    unsafe { libc::recv(fd, (&mut byte as *mut u8).cast(), 1, libc::MSG_DONTWAIT) };
                if n >= 0
                    || !matches!(
                        unsafe { *libc::__errno_location() },
                        libc::EAGAIN | libc::EINTR
                    )
                {
                    cancelled = true;
                    descendants_ok = false;
                }
            }
            if cancelled {
                // Until we reap root, it remains our direct child and its
                // numeric PID cannot be reused, even if proc is unavailable.
                if !root_reaped {
                    unsafe { libc::kill(root, libc::SIGKILL) };
                }
                if unsafe { proc_namespace_matches() } {
                    unsafe { scan_children(None) };
                }
            }
            let mut status = 0;
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG | libc::__WALL) };
            if !root_reaped && pid == root && (libc::WIFEXITED(status) || libc::WIFSIGNALED(status))
            {
                root_reaped = true;
                let bytes = status.to_ne_bytes();
                let packet = [b'R', bytes[0], bytes[1], bytes[2], bytes[3]];
                root_reported = unsafe { send_cancel_packet(fd, &packet) };
            } else if pid > 0 {
                if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
                    descendants_ok = false;
                }
            } else if pid < 0 {
                let errno = unsafe { *libc::__errno_location() };
                if errno == libc::EINTR {
                    continue;
                }
                if errno == libc::ECHILD {
                    if root_reported
                        && unsafe { send_cancel_packet(fd, &[b'D', u8::from(descendants_ok)]) }
                    {
                        unsafe { libc::_exit(0) };
                    }
                    unsafe { libc::_exit(125) };
                }
                // Unexpected wait failure is not ECHILD. Keep the sole owner
                // alive, avoid a busy loop, and let the caller report unknown.
                descendants_ok = false;
                cancelled = true;
                unsafe { libc::poll(std::ptr::null_mut(), 0, 100) };
            } else {
                let mut poll = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // The parent's cleanup deadline only bounds its own wait.
                // Retain the subreaper until ECHILD, even after socket closure.
                if cancelled {
                    unsafe { libc::poll(std::ptr::null_mut(), 0, 50) };
                } else {
                    unsafe { libc::poll(&mut poll, 1, 10) };
                }
            }
        }
    }

    unsafe fn send_cancel_packet(fd: i32, packet: &[u8]) -> bool {
        let n = unsafe {
            libc::send(
                fd,
                packet.as_ptr().cast(),
                packet.len(),
                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
            )
        };
        n == packet.len() as isize
    }

    unsafe fn write_packet(fd: i32, packet: &[u8]) -> bool {
        let mut written = 0;
        while written < packet.len() {
            let count = unsafe {
                libc::write(
                    fd,
                    packet.as_ptr().add(written).cast(),
                    packet.len() - written,
                )
            };
            if count > 0 {
                written += count as usize;
            } else if count < 0 && unsafe { *libc::__errno_location() } == libc::EINTR {
                continue;
            } else {
                return false;
            }
        }
        true
    }
}

#[cfg(all(test, any(windows, target_os = "linux")))]
mod tests {
    use super::*;
    use std::{
        path::Path,
        process::Stdio,
        time::{Duration, Instant},
    };
    const MODE: &str = "LF_FOREGROUND_FIXTURE";
    const MARKER: &str = "LF_FOREGROUND_MARKER";
    const TEST: &str = "process::foreground::tests::owned_foreground_waits_for_closed_stdio_helper";
    fn command(mode: &str, marker: &Path) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", TEST, "--nocapture"])
            .env(MODE, mode)
            .env(MARKER, marker)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    }
    fn wait_file(path: &Path) {
        let start = Instant::now();
        while !path.exists() {
            assert!(
                start.elapsed() < Duration::from_secs(8),
                "synthetic helper did not complete"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    #[test]
    #[allow(clippy::zombie_processes)] // the dedicated supervisor owns/reaps the synthetic orphan
    fn owned_foreground_waits_for_closed_stdio_helper() {
        if let Ok(mode) = std::env::var(MODE) {
            let marker = std::path::PathBuf::from(std::env::var_os(MARKER).unwrap());
            if mode == "leaf" || mode == "leaf-fail" {
                wait_file(&marker.with_extension("allow"));
                std::fs::write(&marker, b"helper completed").unwrap();
                if mode == "leaf-fail" {
                    std::process::exit(17);
                }
                return;
            }
            if mode == "root"
                || mode == "root-detached"
                || mode == "root-fail"
                || mode == "root-session"
            {
                let mut child = command(
                    if mode == "root-fail" {
                        "leaf-fail"
                    } else {
                        "leaf"
                    },
                    &marker,
                );
                #[cfg(target_os = "linux")]
                if mode == "root-detached" {
                    use std::os::unix::process::CommandExt;
                    child.process_group(0);
                }
                #[cfg(target_os = "linux")]
                if mode == "root-session" {
                    use std::os::unix::process::CommandExt;
                    unsafe {
                        child.pre_exec(|| {
                            if libc::setsid() < 0 {
                                Err(io::Error::last_os_error())
                            } else {
                                Ok(())
                            }
                        });
                    }
                }
                child.spawn().unwrap();
                if mode == "root-session" {
                    std::fs::write(marker.with_extension("ready"), b"started").unwrap();
                }
                return;
            }
            panic!("unknown synthetic fixture mode");
        }
        let temp = tempfile::tempdir().unwrap();
        for mode in ["root", "root-detached", "root-fail"] {
            let marker = temp.path().join(mode);
            let mut child = spawn_foreground_owned(&mut command(mode, &marker)).unwrap();
            assert!(child.wait_root().unwrap().success());
            assert!(!marker.exists());
            let allow = marker.with_extension("allow");
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    std::thread::sleep(Duration::from_millis(150));
                    std::fs::write(allow, b"allow").unwrap();
                });
                child.wait_remaining().unwrap();
            });
            assert_eq!(std::fs::read(&marker).unwrap(), b"helper completed");
            assert_eq!(child.positive_completion(), mode != "root-fail");
        }
        let missing = temp.path().join("definitely-missing-program");
        let error = spawn_foreground_owned(&mut Command::new(&missing));
        assert!(matches!(error, Err(SpawnFailure::NotStarted(_))));
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn cancellable_supervisor_waits_for_reaped_detached_tree_on_timeout() {
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("detached");
        let mut child =
            crate::process::spawn_background_cancellable(&mut command("root-session", &marker))
                .unwrap();
        wait_file(&marker.with_extension("ready"));
        std::thread::sleep(Duration::from_millis(100));
        assert!(child.try_wait().unwrap().is_none());
        let started = Instant::now();
        child.stop().unwrap();
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(child.try_wait().unwrap().is_some());
        assert!(!child.positive_completion());
        std::fs::write(marker.with_extension("allow"), b"allow").unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert!(!marker.exists());
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn bounded_supervisor_waits_for_descendant_that_left_the_group() {
        let tmp = tempfile::tempdir().unwrap();
        let marker = tmp.path().join("tracked");
        let mut child =
            super::super::spawn_background_evidenced(&mut command("root-detached", &marker))
                .unwrap();
        assert!(child.try_wait().unwrap().is_none());
        std::fs::write(marker.with_extension("allow"), b"allow").unwrap();
        let start = Instant::now();
        while child.try_wait().unwrap().is_none() {
            assert!(start.elapsed() < Duration::from_secs(8));
            std::thread::sleep(Duration::from_millis(10));
        }
        child.finish().unwrap();
        assert_eq!(std::fs::read(&marker).unwrap(), b"helper completed");
        assert!(child.positive_completion());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bounded_group_does_not_report_success_while_closed_stdio_helper_is_active() {
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("bounded");
        let mut child = super::super::spawn_background(&mut command("root", &marker)).unwrap();
        assert!(child.wait().unwrap().success());
        assert!(!marker.exists());
        assert!(child.finish().is_err());
        assert!(!marker.exists());
        std::fs::write(marker.with_extension("allow"), b"allow").unwrap();
        wait_file(&marker);
        assert_eq!(std::fs::read(marker).unwrap(), b"helper completed");
    }
}
