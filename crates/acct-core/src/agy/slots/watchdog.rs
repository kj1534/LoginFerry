//! The slot lock must cover the entire process tree, including token writers.
use std::{
    collections::BTreeSet,
    io::{self, IsTerminal, Read, Write},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use crate::{
    codex::headless::{self, Capture},
    process::{read_ready, Pipe},
    CoreError,
};

mod retry;

/// Only this typed boundary authorizes releasing a never-dispatched grant.
/// All failures after a child handle exists (including attach/resume failures)
/// are deliberately uncertain, even if later cleanup appeared successful.
pub(super) enum RunFailure {
    BeforeSpawn(CoreError),
    MayHaveStarted(CoreError),
}
impl From<CoreError> for RunFailure {
    fn from(error: CoreError) -> Self {
        Self::MayHaveStarted(error)
    }
}
impl From<io::Error> for RunFailure {
    fn from(error: io::Error) -> Self {
        Self::MayHaveStarted(error.into())
    }
}

fn direct_spawn_error(error: io::Error) -> RunFailure {
    if error.kind() == io::ErrorKind::NotFound {
        RunFailure::BeforeSpawn(error.into())
    } else {
        RunFailure::MayHaveStarted(unconfirmed(error))
    }
}

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::Tree;

#[cfg(unix)]
fn prelaunch_cancellation(signal: i32) -> Result<(), RunFailure> {
    if signal != 0 {
        Err(RunFailure::BeforeSpawn(CoreError::CommandFailed(
            "AGY execution cancelled before launch".into(),
        )))
    } else {
        Ok(())
    }
}

#[cfg(unix)]
static CANCELLED: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// Only the single-command CLI opts in. Library calls must not replace a host's
/// signal handlers. Cleanup, wait and credential persistence stay on the main thread.
#[cfg(unix)]
pub fn install_cli_cancellation() -> io::Result<()> {
    extern "C" fn cancel(signal: i32) {
        CANCELLED.store(signal, std::sync::atomic::Ordering::Relaxed);
    }
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: cancel is a static C signal handler and only stores an atomic.
        if unsafe { libc::signal(signal, cancel as *const () as libc::sighandler_t) }
            == libc::SIG_ERR
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(unix)]
struct Tree {
    group: i32,
    witness: io::PipeReader,
}

#[cfg(unix)]
impl Tree {
    fn spawn(command: &mut Command) -> Result<(std::process::Child, Self), RunFailure> {
        use std::os::{fd::AsRawFd, unix::process::CommandExt};
        // A daemon can leave a process group. Detect inherited handles even when
        // stdout/stderr are passed through. A daemon that closes all inherited
        // descriptors must additionally honor AGY's per-conversation presence lock.
        let (witness, writer) =
            io::pipe().map_err(|error| RunFailure::BeforeSpawn(error.into()))?;
        let fd = writer.as_raw_fd();
        // SAFETY: fcntl is async-signal-safe. Only the forked child's descriptor changes.
        unsafe {
            command.process_group(0).pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().map_err(direct_spawn_error)?;
        let group = child.id() as i32;
        Ok((child, Self { group, witness }))
    }

    // Observe the exact child without reaping it. Its PID (and its private
    // process-group ID) remains reserved until the final child.wait().
    fn root_exited(&self) -> io::Result<bool> {
        loop {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            // SAFETY: exact direct child, valid output storage. WNOWAIT keeps
            // the child and its generation reserved even after exit.
            let result = unsafe {
                libc::waitid(
                    libc::P_PID,
                    self.group as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if result != 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            // SAFETY: waitid initialized the SIGCHLD information (or left the
            // zeroed pid when there is no waitable exit yet).
            let pid = unsafe { info.si_pid() };
            if pid == 0 || pid == self.group {
                return Ok(pid != 0);
            }
            return Err(io::Error::other("Unexpected AGY child identity"));
        }
    }

    fn stop(&mut self, root_finished: bool) -> io::Result<bool> {
        // A failed ownership observation must not fall back to a numeric PGID
        // signal: another process could have reaped the child.
        let exited = self.root_exited()?;
        #[cfg(target_os = "linux")]
        if root_finished
            && exited
            && self.idle()?
            && group_observation(std::path::Path::new("/proc"), self.group)?
                == GroupObservation::Idle
            && group_observation(std::path::Path::new("/proc"), self.group)?
                == GroupObservation::Idle
        {
            // No signal was necessary. A closed witness alone is insufficient:
            // a helper may close its inherited descriptors while still alive.
            return Ok(true);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (root_finished, exited);
        // SAFETY: waitid proved the exact child is still ours (possibly
        // a zombie). Do not reap it before signaling its private group.
        if unsafe { libc::kill(-self.group, libc::SIGKILL) } == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        #[cfg(target_os = "linux")]
        {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if self.root_exited()?
                    && group_observation(std::path::Path::new("/proc"), self.group)?
                        == GroupObservation::Idle
                {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::other(
                        "AGY process group could not be confirmed stopped",
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
        Ok(false)
    }

    fn idle(&mut self) -> io::Result<bool> {
        Ok(read_ready(&mut self.witness, &mut [0])? == Some(0))
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum GroupObservation {
    Idle,
    Active,
    Unknown,
}

#[cfg(target_os = "linux")]
fn stat_group(raw: &[u8]) -> Option<(i32, bool)> {
    // comm may contain spaces, brackets or non-UTF8 bytes. The numeric tail
    // after its closing parenthesis is the stable /proc stat format.
    let end = raw.iter().rposition(|byte| *byte == b')')?;
    let mut fields = std::str::from_utf8(&raw[end + 1..])
        .ok()?
        .split_ascii_whitespace();
    let state = fields.next()?;
    fields.next()?; // parent PID
    let group = fields.next()?.parse().ok()?;
    // A zombie process leader can still have live worker threads. The
    // twentieth stat field is num_threads; do not treat such a group member
    // as dead merely from its leader state.
    let threads: u32 = fields.nth(14)?.parse().ok()?;
    Some((group, threads == 1 && matches!(state, "Z" | "X" | "x")))
}

#[cfg(target_os = "linux")]
fn group_observation(proc: &std::path::Path, group: i32) -> io::Result<GroupObservation> {
    let mut root_seen = false;
    let mut unknown = false;
    for entry in std::fs::read_dir(proc)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        let stat = match std::fs::read(entry.path().join("stat")) {
            Ok(stat) => stat,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // A disappearing PID cannot itself still write. If the
                // directory remains, however, this is incomplete metadata.
                if entry.path().try_exists()? {
                    unknown = true;
                }
                continue;
            }
            Err(_) => {
                unknown = true;
                continue;
            }
        };
        let Some((actual_group, dead)) = stat_group(&stat) else {
            unknown = true;
            continue;
        };
        if pid == group {
            root_seen = actual_group == group && dead;
        } else if actual_group == group && !dead {
            return Ok(GroupObservation::Active);
        }
    }
    Ok(if root_seen && !unknown {
        GroupObservation::Idle
    } else {
        GroupObservation::Unknown
    })
}

pub(super) struct RunOutcome {
    pub exit_code: i32,
    pub ids: BTreeSet<String>,
    pub natural_completion: bool,
}

fn pump(
    pipe: &mut Option<impl Read + Pipe>,
    sink: &mut impl Write,
    capture: &mut Capture,
    bind: bool,
    observe: impl FnMut(&str),
) -> io::Result<bool> {
    let Some(reader) = pipe else { return Ok(false) };
    let mut bytes = [0; 8192];
    match read_ready(reader, &mut bytes)? {
        None => return Ok(false),
        Some(0) => *pipe = None,
        Some(n) => {
            capture.feed_with(&bytes[..n], bind, observe);
            sink.write_all(&bytes[..n])?;
            sink.flush()?;
        }
    }
    Ok(true)
}

fn unconfirmed(error: impl std::fmt::Display) -> CoreError {
    CoreError::RecoveryRequired(format!(
        "Could not confirm AGY shutdown ({error}). Stop remaining helpers and inspect the isolated home before recovery"
    ))
}

pub(super) fn run(
    command: &mut Command,
    no_job_bind: bool,
    timeout: Option<Duration>,
    home: Option<&std::path::Path>,
) -> Result<RunOutcome, RunFailure> {
    let bind = !no_job_bind;
    // With capture disabled, keep native terminal handles for interactive AGY.
    // An inherited TTY cannot report structured progress to the supervisor.
    let home = home.filter(|_| timeout.is_some() && (bind || !io::stdout().is_terminal()));
    if bind || home.is_some() {
        command.stdout(Stdio::piped());
    }
    if bind || (home.is_some() && !io::stderr().is_terminal()) {
        command.stderr(Stdio::piped());
    }
    #[cfg(unix)]
    prelaunch_cancellation(CANCELLED.load(std::sync::atomic::Ordering::Relaxed))?;
    let mut log = home.and_then(retry::RunLog::before_spawn);
    let mut retries = retry::RetryWindow::default();
    let (mut child, tree) = Tree::spawn(command)?;
    #[cfg(unix)]
    let mut tree = tree;
    let mut out = child.stdout.take();
    let mut err = child.stderr.take();
    let mut stdout = Capture::default();
    let mut stderr = Capture::default();
    // A blocking tee or an unconditional join can hang forever when an escaped
    // descendant retains one pipe. Poll both pipes and give EOF a bounded grace.
    enum End {
        RootExited,
        #[cfg(unix)]
        Cancelled,
        Timeout,
    }
    let result = (|| -> io::Result<End> {
        loop {
            #[cfg(unix)]
            if CANCELLED.load(std::sync::atomic::Ordering::Relaxed) != 0 {
                return Ok(End::Cancelled);
            }
            #[cfg(unix)]
            let root_exited = tree.root_exited()?;
            #[cfg(windows)]
            let root_exited = child.try_wait()?.is_some();
            if root_exited {
                return Ok(End::RootExited);
            }
            let now = Instant::now();
            if log
                .as_mut()
                .is_some_and(|l| l.poll(&mut retries, now).is_err())
            {
                // Log files are optional. Native pipe diagnostics remain authoritative.
                log = None;
            }
            let progress = pump(&mut err, &mut io::stderr(), &mut stderr, bind, |line| {
                if home.is_some() {
                    retries.diagnostic(line, now);
                }
            })? | pump(&mut out, &mut io::stdout(), &mut stdout, bind, |line| {
                if home.is_some()
                    && retries.output(line)
                    && log.as_mut().is_some_and(|l| l.progressed(now).is_err())
                {
                    log = None;
                }
            })?;
            if timeout.is_some_and(|budget| retries.expired(now, budget)) {
                return Ok(End::Timeout);
            }
            if !progress {
                thread::sleep(Duration::from_millis(5));
            }
        }
    })();
    let root_finished = matches!(&result, Ok(End::RootExited));
    let stop = tree.stop(root_finished);
    let natural_tree = match stop {
        Ok(natural) => natural,
        // Never attempt a bare PID/PGID signal when exact ownership or tree
        // completion could not be established. Leave the original fence.
        Err(error) => return Err(unconfirmed(error).into()),
    };
    let status = child.wait().map_err(unconfirmed)?;
    let stopped = Instant::now();
    loop {
        #[cfg(unix)]
        let idle = tree.idle().map_err(unconfirmed)?;
        #[cfg(windows)]
        let idle = true; // QueryInformationJobObject confirmed zero active processes.
        if idle && out.is_none() && err.is_none() {
            break;
        }
        if stopped.elapsed() > Duration::from_secs(1) {
            return Err(unconfirmed("a descendant still holds an inherited handle").into());
        }
        let progress = pump(&mut out, &mut io::stdout(), &mut stdout, bind, |_| {})
            .map_err(unconfirmed)?
            | pump(&mut err, &mut io::stderr(), &mut stderr, bind, |_| {}).map_err(unconfirmed)?;
        if !progress {
            thread::sleep(Duration::from_millis(5));
        }
    }
    if bind {
        stdout.finish();
        stderr.finish();
        stdout.ids.extend(stderr.ids);
    }
    #[cfg(unix)]
    {
        let signal = CANCELLED.load(std::sync::atomic::Ordering::Relaxed);
        if signal != 0 {
            eprintln!("acct: AGY cancelled. Stopped the process tree.");
            return Ok(RunOutcome {
                exit_code: 128 + signal,
                ids: BTreeSet::new(),
                natural_completion: false,
            });
        }
    }
    let code = if matches!(result?, End::Timeout) {
        eprintln!(
            "acct: AGY retry timed out after {}s. Stopped the process tree (exit 124).",
            timeout.expect("a timeout triggered").as_secs()
        );
        124
    } else {
        headless::exit_code(status)
    };
    Ok(RunOutcome {
        exit_code: code,
        ids: stdout.ids,
        natural_completion: root_finished && natural_tree,
    })
}

#[cfg(test)]
mod boundary_tests {
    use super::*;

    #[test]
    fn only_definite_prelaunch_failure_is_not_dispatched() {
        assert!(matches!(
            direct_spawn_error(io::Error::from(io::ErrorKind::NotFound)),
            RunFailure::BeforeSpawn(CoreError::Io(_))
        ));
        assert!(matches!(
            direct_spawn_error(io::Error::from(io::ErrorKind::Other)),
            RunFailure::MayHaveStarted(CoreError::RecoveryRequired(_))
        ));
        assert!(matches!(
            RunFailure::from(io::Error::from(io::ErrorKind::NotFound)),
            RunFailure::MayHaveStarted(CoreError::Io(_))
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_group_observation_distinguishes_live_closed_fd_helper_from_zombies_and_missing_metadata(
    ) {
        let root = tempfile::tempdir().unwrap();
        let stat = |pid: i32, state: &str, group: i32, threads: u32| {
            let dir = root.path().join(pid.to_string());
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("stat"),
                format!("{pid} (fixture with ) paren) {state} 1 {group} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {threads}"),
            )
            .unwrap();
        };
        stat(42, "Z", 42, 1);
        stat(44, "S", 900, 1);
        assert!(group_observation(root.path(), 42).unwrap() == GroupObservation::Idle);
        stat(43, "S", 42, 1);
        assert!(group_observation(root.path(), 42).unwrap() == GroupObservation::Active);
        stat(43, "Z", 42, 2);
        assert!(group_observation(root.path(), 42).unwrap() == GroupObservation::Active);
        stat(43, "Z", 42, 1);
        assert!(group_observation(root.path(), 42).unwrap() == GroupObservation::Idle);
        std::fs::remove_file(root.path().join("43/stat")).unwrap();
        assert!(group_observation(root.path(), 42).unwrap() == GroupObservation::Unknown);
        std::fs::remove_file(root.path().join("42/stat")).unwrap();
        assert!(group_observation(root.path(), 42).unwrap() == GroupObservation::Unknown);
    }

    #[cfg(unix)]
    #[test]
    fn cancellation_before_spawn_is_not_dispatched_without_changing_signal_state() {
        assert!(prelaunch_cancellation(0).is_ok());
        assert!(matches!(
            prelaunch_cancellation(libc::SIGINT),
            Err(RunFailure::BeforeSpawn(CoreError::CommandFailed(_)))
        ));
    }
}
