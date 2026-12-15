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

pub(crate) fn stop_tree(child: &mut Child) {
    #[cfg(unix)]
    {
        // The subprocess leads a private group, including any helpers it launched.
        unsafe {
            libc::kill(-(child.id() as i32), libc::SIGKILL);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
        let taskkill = env::var_os("SystemRoot").map(PathBuf::from).map_or_else(
            || PathBuf::from("taskkill.exe"),
            |root| root.join("System32/taskkill.exe"),
        );
        if let Ok(mut cleanup) = Command::new(taskkill)
            .args(["/pid", &child.id().to_string(), "/t", "/f"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            let start = Instant::now();
            while matches!(cleanup.try_wait(), Ok(None)) && start.elapsed() < Duration::from_secs(2)
            {
                thread::sleep(Duration::from_millis(10));
            }
            let _ = cleanup.kill();
            let _ = cleanup.wait();
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

pub(crate) fn output(
    command: &mut Command,
    label: &str,
    timeout_secs: u64,
) -> Result<(bool, Vec<u8>), CoreError> {
    capture_output(command, label, timeout_secs, false)
        .map(|(success, stdout, _)| (success, stdout))
}

pub(crate) fn output_with_stderr(
    command: &mut Command,
    label: &str,
    timeout_secs: u64,
) -> Result<(bool, Vec<u8>, Vec<u8>), CoreError> {
    capture_output(command, label, timeout_secs, true)
}

fn capture_output(
    command: &mut Command,
    label: &str,
    timeout_secs: u64,
    capture_stderr: bool,
) -> Result<(bool, Vec<u8>, Vec<u8>), CoreError> {
    let start = Instant::now();
    let timeout = Duration::from_secs(timeout_secs);
    background(command);
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(if capture_stderr {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .spawn()
        .map_err(|_| CoreError::CommandFailed(format!("Could not start {label}")))?;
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
        stop_tree(&mut child);
    }
    result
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
            )))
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
