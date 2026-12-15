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

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::Tree;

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
    fn spawn(command: &mut Command) -> io::Result<(std::process::Child, Self)> {
        use std::os::{fd::AsRawFd, unix::process::CommandExt};
        // A daemon can leave a process group. Detect inherited handles even when
        // stdout/stderr are passed through. A daemon that closes all inherited
        // descriptors must additionally honor AGY's per-conversation presence lock.
        let (witness, writer) = io::pipe()?;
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
        let child = command.spawn()?;
        let group = child.id() as i32;
        Ok((child, Self { group, witness }))
    }

    fn stop(&self) -> io::Result<()> {
        // SAFETY: spawn made the child leader of a private process group.
        if unsafe { libc::kill(-self.group, libc::SIGKILL) } == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        Ok(())
    }

    fn idle(&mut self) -> io::Result<bool> {
        Ok(read_ready(&mut self.witness, &mut [0])? == Some(0))
    }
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
) -> Result<(i32, BTreeSet<String>), CoreError> {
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
    if CANCELLED.load(std::sync::atomic::Ordering::Relaxed) != 0 {
        return Err(CoreError::CommandFailed(
            "AGY execution cancelled before launch".into(),
        ));
    }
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
    let result = (|| -> io::Result<bool> {
        loop {
            #[cfg(unix)]
            if CANCELLED.load(std::sync::atomic::Ordering::Relaxed) != 0 {
                return Ok(false);
            }
            if child.try_wait()?.is_some() {
                return Ok(false);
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
                return Ok(true);
            }
            if !progress {
                thread::sleep(Duration::from_millis(5));
            }
        }
    })();
    if let Err(error) = tree.stop() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(unconfirmed(error));
    }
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
            return Err(unconfirmed("a descendant still holds an inherited handle"));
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
            return Ok((128 + signal, BTreeSet::new()));
        }
    }
    let code = if result? {
        eprintln!(
            "acct: AGY retry timed out after {}s. Stopped the process tree (exit 124).",
            timeout.expect("a timeout triggered").as_secs()
        );
        124
    } else {
        headless::exit_code(status)
    };
    Ok((code, stdout.ids))
}
