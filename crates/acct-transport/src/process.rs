//! Hidden-console process execution and the command-line helpers shared by every transport.

use std::{
    env,
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use crate::{ExecOutput, TransportError};

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
#[cfg(unix)]
use unix as platform;
#[cfg(windows)]
use windows as platform;
#[cfg(all(test, windows))]
pub(crate) use windows::wait_for_console;
#[cfg(windows)]
pub(crate) use windows::{console_exited, spawn_console};

/// Timeout used when a request names none.
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
/// Per-stream capture ceiling; a runaway child must not exhaust desktop memory.
const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const DRAIN_GRACE: Duration = Duration::from_secs(1);

/// Build a command for use with the background runner.
pub fn hidden_command(program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    configure_background(&mut command);
    command
}

/// Detach the child from the parent console and its process group, so a timeout can kill the
/// whole tree without touching this process.
pub fn configure_background(command: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW
        command.creation_flags(0x0800_0000);
    }
}

/// Run `command` with piped stdio, capturing both streams and enforcing `timeout_secs`.
///
/// Only read ready pipes, so inherited handles cannot strand a reader after the deadline.
pub fn run(command: Command, timeout_secs: u64) -> Result<ExecOutput, TransportError> {
    run_with_input(command, None, None, timeout_secs, false)
}

/// Only a user-requested, typed local start/resume command may ask its exact
/// child to leave the private bounded job. The root and all other descendants
/// remain supervised; no ordinary query, terminal, SSH or stdin command can
/// take this path.
pub(crate) fn run_with_local_handoff(
    mut command: Command,
    timeout_secs: u64,
) -> Result<ExecOutput, TransportError> {
    command.env("LOGIN_FERRY_LOCAL_HANDOFF", "1");
    run_with_input(command, None, None, timeout_secs, true)
}

/// Run `command` and write `stdin_bytes` to its standard input before it exits.
///
/// The bytes are written from a scoped thread, so a child that produces output before reading
/// all of its input cannot deadlock against the captured pipes.
pub fn run_with_stdin(
    command: Command,
    stdin_bytes: &[u8],
    timeout_secs: u64,
) -> Result<ExecOutput, TransportError> {
    run_with_input(command, Some(stdin_bytes), None, timeout_secs, false)
}

/// OpenSSH's main client writes its authentication diagnostics via `-E` into
/// this exclusive, current-user-only directory. Remote stderr and ProxyJump
/// stderr never become authentication evidence. The retained file handle makes
/// a replacement pathname useless as evidence; only the exact file and empty
/// directory are removed, never a recursive tree.
pub(crate) struct SshKeyTrace {
    dir: PathBuf,
    verified_dir: acct_peer::PrivateTraceDir,
    path: PathBuf,
    file: Option<File>,
}

impl SshKeyTrace {
    pub(crate) fn new() -> Result<Self, TransportError> {
        use ring::rand::{SecureRandom, SystemRandom};
        let mut bytes = [0u8; 16];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| TransportError::invalid_target("Could not create private SSH trace"))?;
        let suffix = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let dir =
            std::path::absolute(env::temp_dir())?.join(format!("loginferry-ssh-trace-{suffix}"));
        let verified_dir = acct_peer::PrivateTraceDir::create(&dir).map_err(|_| {
            TransportError::invalid_target("Could not create private SSH trace directory")
        })?;
        let path = dir.join("ssh-client.log");
        let result = (|| {
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let created = opts.open(&path)?;
            verified_dir
                .check_file(&path, &created)
                .map_err(|_| io::Error::other("private file identity"))?;
            // Keep a read-only handle: Windows OpenSSH's append handle may
            // permit shared reads but not an already-open writer.
            let file = File::open(&path)?;
            verified_dir
                .check_file(&path, &file)
                .map_err(|_| io::Error::other("private file identity"))?;
            Ok::<_, io::Error>(file)
        })();
        match result {
            Ok(file) => {
                let trace = Self {
                    dir,
                    verified_dir,
                    path,
                    file: Some(file),
                };
                trace
                    .verified_dir
                    .check_file(&trace.path, trace.file())
                    .map_err(|_| {
                        TransportError::invalid_target(
                            "Could not verify the private SSH trace file",
                        )
                    })?;
                Ok(trace)
            }
            Err(_) => {
                if verified_dir.check().is_ok() {
                    let _ = fs::remove_dir(&dir);
                }
                Err(TransportError::invalid_target(
                    "Could not open private SSH trace file",
                ))
            }
        }
    }
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
    pub(crate) fn file(&self) -> &File {
        self.file.as_ref().expect("trace file held until drop")
    }
    pub(crate) fn host_keys(&self) -> Option<Vec<String>> {
        self.verified_dir.check_file(&self.path, self.file()).ok()?;
        read_ssh_host_keys(self.file())
    }
}

impl Drop for SshKeyTrace {
    fn drop(&mut self) {
        let same = self.path.parent() == Some(self.dir.as_path())
            && self
                .file
                .as_ref()
                .is_some_and(|file| self.verified_dir.check_file(&self.path, file).is_ok());
        drop(self.file.take());
        // Only remove the verified exact file and now-empty verified directory.
        // On ambiguity retain protected diagnostics; never recursively delete.
        if same
            && self.verified_dir.check().is_ok()
            && fs::remove_file(&self.path).is_ok()
            && self.verified_dir.check().is_ok()
        {
            let _ = fs::remove_dir(&self.dir);
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum TraceEvidence<'a> {
    Local(&'a SshKeyTrace),
    #[cfg(all(test, windows))]
    Fixture(&'a File),
}

impl TraceEvidence<'_> {
    fn host_keys(self) -> Option<Vec<String>> {
        match self {
            Self::Local(trace) => trace.host_keys(),
            #[cfg(all(test, windows))]
            Self::Fixture(file) => read_ssh_host_keys(file),
        }
    }
}

fn read_ssh_host_keys(file: &File) -> Option<Vec<String>> {
    const LIMIT: u64 = 256 * 1024;
    if file.metadata().ok()?.len() > LIMIT {
        return None;
    }
    let mut reader = file.try_clone().ok()?;
    reader.seek(SeekFrom::Start(0)).ok()?;
    let mut bytes = Vec::new();
    reader.take(LIMIT + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > LIMIT {
        return None;
    }
    ssh_host_keys(&bytes)
}

/// Wait for the exact first readiness line from this same child before moving
/// any payload into its stdin pipe. Mismatch, EOF, or timeout never starts a writer.
pub(crate) fn run_after_ready(
    command: Command,
    ready: &str,
    host_keys: &[String],
    local_trace: Option<TraceEvidence<'_>>,
    stdin_bytes: &[u8],
    timeout_secs: u64,
) -> Result<ExecOutput, TransportError> {
    run_with_input(
        command,
        Some(stdin_bytes),
        Some((ready, host_keys, local_trace)),
        timeout_secs,
        false,
    )
}

/// Parse only the main client's isolated local `-E` trace, never stderr.
/// Require a single negotiated key; certificate-host traces fail closed.
fn ssh_host_keys(local_trace: &[u8]) -> Option<Vec<String>> {
    use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
    let text = String::from_utf8_lossy(local_trace);
    let text = text
        .rsplit_once('\n')
        .map(|(complete, _)| complete)
        .unwrap_or("");
    let mut keys = Vec::new();
    for line in text.split_terminator('\n') {
        let line = line.trim_end_matches('\r');
        if line.starts_with("debug1: Server host certificate:") {
            return None;
        }
        if let Some(reported) = line.strip_prefix("debug1: Server host key: ") {
            let mut words = reported.split_ascii_whitespace();
            let kind = words.next()?;
            let fingerprint = words.next()?;
            if words.next().is_some()
                || kind.is_empty()
                || !kind
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
                || STANDARD_NO_PAD
                    .decode(fingerprint.strip_prefix("SHA256:")?)
                    .ok()?
                    .len()
                    != 32
                || !keys.is_empty()
            {
                return None;
            }
            keys.push(format!("{kind} {fingerprint}"));
        }
    }
    Some(keys)
}

fn ready_failure() -> TransportError {
    TransportError::CommandFailed {
        message: "The verified SSH session did not confirm its scoped readiness".into(),
        exit_code: Some(125),
        stdout: String::new(),
        stderr: String::new(),
    }
}

fn wait_ready(
    child: &mut Child,
    expected: &str,
    expected_host_keys: &[String],
    trace: Option<TraceEvidence<'_>>,
    start: Instant,
    timeout: Duration,
    timeout_secs: u64,
) -> Result<(), TransportError> {
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let mut line = Vec::new();
    let mut diagnostics = Vec::new();
    loop {
        if start.elapsed() >= timeout {
            return Err(TransportError::Timeout(timeout_secs));
        }
        let mut progress = drain(&mut stdout, &mut line).map_err(|_| ready_failure())?;
        // Drain ordinary stderr only to avoid pipe pressure. It is not an
        // authentication source, even if it looks like OpenSSH debug output.
        while drain(&mut stderr, &mut diagnostics).map_err(|_| ready_failure())? {
            progress = true;
            if diagnostics.len() > 64 * 1024 || start.elapsed() >= timeout {
                return Err(ready_failure());
            }
        }
        if diagnostics.len() > 64 * 1024 || line.len() > expected.len() + 2 {
            return Err(ready_failure());
        }
        if let Some(end) = line.iter().position(|&byte| byte == b'\n') {
            if end + 1 != line.len()
                || line[..end].strip_suffix(b"\r").unwrap_or(&line[..end]) != expected.as_bytes()
            {
                return Err(ready_failure());
            }
            let keys = match trace {
                Some(trace) => trace.host_keys().ok_or_else(ready_failure)?,
                None if cfg!(test) && expected_host_keys.is_empty() => Vec::new(),
                None => return Err(ready_failure()),
            };
            if !expected_host_keys.starts_with(&keys) {
                return Err(ready_failure());
            }
            if keys == expected_host_keys {
                if start.elapsed() >= timeout {
                    return Err(TransportError::Timeout(timeout_secs));
                }
                child.stdout = stdout;
                child.stderr = stderr;
                return Ok(());
            }
            // No local key trace yet: wait boundedly without sending GO or payload.
        }
        if stdout.is_none() || child.try_wait().map_err(|_| ready_failure())?.is_some() {
            return Err(ready_failure());
        }
        if start.elapsed() >= timeout {
            return Err(TransportError::Timeout(timeout_secs));
        }
        if !progress {
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn run_with_input(
    mut command: Command,
    stdin_bytes: Option<&[u8]>,
    ready: Option<(&str, &[String], Option<TraceEvidence<'_>>)>,
    timeout_secs: u64,
    allow_handoff: bool,
) -> Result<ExecOutput, TransportError> {
    let timeout_secs = timeout_secs.max(1);
    let timeout = Duration::from_secs(timeout_secs);
    configure_background(&mut command);
    if !allow_handoff {
        command.env_remove("LOGIN_FERRY_LOCAL_HANDOFF");
    }
    command
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let (mut child, tree) = platform::spawn(&mut command, allow_handoff)?;
    let start = Instant::now();
    if let Some((expected, host_keys, trace)) = ready {
        if let Err(error) = wait_ready(
            &mut child,
            expected,
            host_keys,
            trace,
            start,
            timeout,
            timeout_secs,
        ) {
            tree.terminate();
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
    }
    let stdin = child.stdin.take();
    thread::scope(|scope| {
        let writer = stdin_bytes.map(|bytes| {
            let mut pipe = stdin.expect("stdin is piped whenever bytes are supplied");
            scope.spawn(move || {
                // Only after the same SSH child's READY and server keys matched.
                // The remote reads exactly this fixed-length acknowledgment before
                // any mutation, leaving subsequent payload bytes untouched.
                if let Some((marker, _, _)) = ready {
                    pipe.write_all(marker.as_bytes())?;
                }
                pipe.write_all(bytes)?;
                pipe.flush()
            })
        });
        let result = capture(&mut child, start, timeout, timeout_secs);
        if result.is_err() {
            // Terminating the tree closes the child's end of the stdin pipe, so the writer
            // below can never block on a full pipe buffer.
            tree.terminate();
            // Also reap the root when a platform cleanup operation fails.
            let _ = child.kill();
            let _ = child.wait();
        }
        // A helper may have inherited only stdin. Once the root exits, no
        // descendant should keep a full pipe (and the scoped writer) alive.
        if result.is_ok() && writer.as_ref().is_some_and(|thread| !thread.is_finished()) {
            tree.terminate();
        }
        let write_error = writer.and_then(|writer| match writer.join() {
            Ok(Ok(())) => None,
            // A child that fails after closing its stdin reports that failure instead. A child
            // that exits successfully after reading only part of the payload is a short write,
            // so it must not pass as a completed command.
            Ok(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe => match &result {
                Ok(output) if output.success() => Some(io::Error::other(
                    "the command closed its stdin before the whole payload was written",
                )),
                _ => None,
            },
            Ok(Err(error)) => Some(error),
            Err(_) => Some(io::Error::other("the stdin writer panicked")),
        });
        match write_error {
            // A failed write means the child never received the whole payload, so an exit code
            // alone cannot be trusted.
            Some(error) if result.is_ok() => Err(error.into()),
            _ => result,
        }
    })
}

fn capture(
    child: &mut Child,
    start: Instant,
    timeout: Duration,
    timeout_secs: u64,
) -> Result<ExecOutput, TransportError> {
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exited = None;
    loop {
        let progress = drain(&mut out_pipe, &mut stdout)? | drain(&mut err_pipe, &mut stderr)?;
        if let Some(status) = child.try_wait()? {
            if out_pipe.is_none() && err_pipe.is_none() {
                return Ok(ExecOutput {
                    exit_code: status.code(),
                    stdout,
                    stderr,
                });
            }
            if exited.get_or_insert_with(Instant::now).elapsed() >= DRAIN_GRACE {
                return Err(io::Error::other("command exited with output pipes still open").into());
            }
        }
        if start.elapsed() >= timeout {
            return Err(TransportError::Timeout(timeout_secs));
        }
        if !progress {
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn drain<P: Read + platform::Pipe>(pipe: &mut Option<P>, output: &mut Vec<u8>) -> io::Result<bool> {
    let Some(reader) = pipe.as_mut() else {
        return Ok(false);
    };
    let Some(available) = reader.available()? else {
        *pipe = None;
        return Ok(true);
    };
    if available == 0 {
        return Ok(false);
    }
    let mut bytes = [0; 8192];
    let limit = available.min(bytes.len());
    match reader.read(&mut bytes[..limit]) {
        Ok(0) => *pipe = None,
        Ok(count) if output.len() + count <= MAX_OUTPUT_BYTES => {
            output.extend_from_slice(&bytes[..count]);
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "command output exceeded the capture limit",
            ))
        }
        Err(error) if error.kind() == io::ErrorKind::Interrupted => return Ok(false),
        Err(error) => return Err(error),
    }
    Ok(true)
}

/// Quote one value for a POSIX shell. The result is always a single `'…'` word, so no
/// metacharacter, space or newline in `value` can split or extend the command.
pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

/// Quote one value as a PowerShell single-quoted literal.
pub fn powershell_single_quote(value: &str) -> String {
    let mut quoted = String::from("'");
    for ch in value.chars() {
        if matches!(ch, '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}') {
            quoted.push(ch);
        }
        quoted.push(ch);
    }
    quoted.push('\'');
    quoted
}

/// Accept a host, distribution or user name that can be handed to `ssh`/`wsl` as one argument.
///
/// Rejects empty values, anything starting with `-` (option injection) and any control or
/// whitespace character (argument splitting).
pub fn validate_endpoint_token(value: &str) -> Option<&str> {
    (!value.is_empty()
        && !value.starts_with('-')
        && value
            .chars()
            .all(|ch| ch.is_alphanumeric() || matches!(ch, '.' | '_' | '-')))
    .then_some(value)
}

pub(crate) fn valid_user(value: &str) -> bool {
    validate_endpoint_token(value).is_some() && value.is_ascii()
}

pub(crate) fn valid_ssh_host(value: &str) -> bool {
    if value.contains(':') {
        return value.parse::<std::net::Ipv6Addr>().is_ok();
    }
    valid_user(value)
}

pub(crate) fn command_text(value: &OsStr) -> Result<&str, TransportError> {
    value
        .to_str()
        .filter(|text| !text.chars().any(char::is_control))
        .ok_or_else(|| {
            TransportError::invalid_target(
                "command arguments must be Unicode without control characters",
            )
        })
}

pub(crate) fn posix_remote_script(script: &str) -> String {
    use std::fmt::Write;

    // Encode the format using only octal escapes, so a mismatched remote shell never
    // sees user input as syntax and the POSIX side needs only shell builtins.
    let mut format = String::with_capacity(script.len() * 4);
    for byte in script.bytes() {
        write!(format, "\\{byte:03o}").expect("writing to a String");
    }
    format!(r#"exec /bin/sh -c "$(printf '{format}')""#)
}

/// Build a PowerShell statement that runs `program` with `args` as literal values.
///
/// Every value is a PowerShell single-quoted literal, so no argument can be read as a separate
/// command, and the caller can hand the result to `-EncodedCommand`.
pub fn powershell_invocation(program: &str, args: &[String]) -> String {
    let mut script = String::from("$ErrorActionPreference = 'Stop'; & ");
    script.push_str(&powershell_single_quote(program));
    for arg in args {
        script.push(' ');
        script.push_str(&powershell_single_quote(arg));
    }
    script
}

/// Launch a native executable with an exact Windows argv and wait for it.
pub(crate) fn powershell_process(program: &str, args: &[String]) -> String {
    powershell_launch(program, args, true)
}

pub(crate) fn powershell_launch(program: &str, args: &[String], interactive: bool) -> String {
    if program.eq_ignore_ascii_case("acct.exe") {
        powershell_acct_launch(None, args, interactive)
    } else {
        powershell_launch_binary(&powershell_single_quote(program), args, interactive)
    }
}

/// Distinguish an unset remote acct from an explicitly configured bare
/// executable name. Discovery and launch use the same literal/PATH resolver.
pub(crate) fn powershell_acct_launch(
    configured: Option<&str>,
    args: &[String],
    interactive: bool,
) -> String {
    let binary = match configured {
        Some(program) if program.contains(['\\', '/', ':']) => powershell_single_quote(program),
        _ => {
            let acct_bin = configured.map_or_else(|| "$null".into(), powershell_single_quote);
            format!("$($acctBin = {acct_bin}\n{}\nif (-not $acctPath) {{ throw 'acct.exe is unavailable' }}\n$acctPath)",crate::discovery::WINDOWS_RESOLVE)
        }
    };
    powershell_launch_binary(&binary, args, interactive)
}

fn powershell_launch_binary(binary: &str, args: &[String], interactive: bool) -> String {
    // A hidden process may lose inherited console handles on Windows. Copy both pipes
    // concurrently, without letting PowerShell decode or reformat the CLI's JSON.
    let launch = if interactive {
        "$child = [Diagnostics.Process]::Start($info)\n\
         $child.WaitForExit()"
    } else {
        "$info.CreateNoWindow = $true\n\
         $info.RedirectStandardOutput = $true\n\
         $info.RedirectStandardError = $true\n\
         $child = [Diagnostics.Process]::Start($info)\n\
         $stdout = $child.StandardOutput.BaseStream.CopyToAsync([Console]::OpenStandardOutput())\n\
         $stderr = $child.StandardError.BaseStream.CopyToAsync([Console]::OpenStandardError())\n\
         $child.WaitForExit()\n\
         $stdout.Wait()\n\
         $stderr.Wait()"
    };
    let arguments = args
        .iter()
        .map(|arg| windows_arg(arg))
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "$ErrorActionPreference = 'Stop'\n\
         $info = New-Object Diagnostics.ProcessStartInfo\n\
         $info.FileName = {}\n\
         $info.Arguments = {}\n\
         $info.UseShellExecute = $false\n\
         {launch}",
        binary,
        powershell_single_quote(&arguments),
    )
}

pub(crate) fn command_strings(args: &[OsString]) -> Result<Vec<String>, TransportError> {
    args.iter()
        .map(|arg| command_text(arg).map(str::to_owned))
        .collect()
}
/// Quote one argument following the Windows `CommandLineToArgvW` rules.
pub fn windows_arg(value: &str) -> String {
    // WSL inspects its leading switches before applying normal argv quoting.
    if !value.is_empty() && !value.contains([' ', '\t', '"']) {
        return value.to_owned();
    }
    let mut quoted = String::from("\"");
    let mut backslashes = 0;
    for ch in value.chars() {
        if ch == '\\' {
            backslashes += 1;
            continue;
        }
        let count = if ch == '"' {
            backslashes * 2 + 1
        } else {
            backslashes
        };
        quoted.extend(std::iter::repeat_n('\\', count));
        quoted.push(ch);
        backslashes = 0;
    }
    quoted.extend(std::iter::repeat_n('\\', backslashes * 2));
    quoted.push('"');
    quoted
}

/// Encode a PowerShell script for `-EncodedCommand` (base64 of UTF-16LE).
pub fn powershell_encode(script: &str) -> String {
    use base64::Engine as _;

    let bytes = script
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    base64::engine::general_purpose::STANDARD.encode(&bytes)
}

/// Join `relative_path` under `<root>\System32` one component at a time, so the result uses
/// the native separator even when the caller writes `OpenSSH/ssh.exe`.
fn system32_path(root: impl AsRef<Path>, relative_path: &str) -> PathBuf {
    let mut path = root.as_ref().join("System32");
    for part in relative_path
        .split(['/', '\\'])
        .filter(|part| !part.is_empty())
    {
        path.push(part);
    }
    path
}

/// Resolve a program under `%SystemRoot%\System32`, falling back to a bare name for `PATH`.
pub fn system_program(relative_path: &str, name: &str) -> PathBuf {
    env::var_os("SystemRoot")
        .map(|root| system32_path(root, relative_path))
        .filter(|path| path.is_file())
        .unwrap_or_else(|| PathBuf::from(name))
}

pub fn wsl_program() -> PathBuf {
    system_program("wsl.exe", "wsl.exe")
}

pub fn ssh_program() -> PathBuf {
    system_program(
        "OpenSSH/ssh.exe",
        if cfg!(windows) { "ssh.exe" } else { "ssh" },
    )
}

pub fn powershell_program() -> PathBuf {
    system_program("WindowsPowerShell/v1.0/powershell.exe", "powershell.exe")
}

/// Find `name` on `PATH` without consulting a shell.
pub fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    env::split_paths(&path)
        .filter(|dir| !dir.as_os_str().is_empty())
        .find_map(|dir| {
            let base = dir.join(name);
            #[cfg(windows)]
            let candidates = if Path::new(name).extension().is_some() {
                vec![base]
            } else {
                vec![base.with_extension("exe"), base]
            };
            #[cfg(not(windows))]
            let candidates = vec![base];
            candidates
                .into_iter()
                .find(|file| executable(file))
                .and_then(|file| std::path::absolute(&file).ok())
        })
}

/// Find an installed application by name, under the usual install roots and then `PATH`.
pub fn find_application(name: &str, install_path: Option<&str>) -> Option<PathBuf> {
    let installed = ["LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)"]
        .into_iter()
        .filter_map(env::var_os)
        .filter_map(|root| install_path.map(|path| PathBuf::from(root).join(path).join(name)));
    let path = env::var_os("PATH").unwrap_or_default();
    installed
        .chain(env::split_paths(&path).map(|dir| dir.join(name)))
        .find(|file| file.is_absolute() && executable(file))
}

/// True when `path` is a regular file this process may execute.
pub fn executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn remote_launch_uses_discovery_order_only_for_automatic_acct() {
        let args = vec!["literal & argument".to_owned()];
        for interactive in [false, true] {
            let auto = powershell_acct_launch(None, &args, interactive);
            assert!(auto.contains("$acctBin = $null"));
            assert!(auto.contains(crate::discovery::WINDOWS_RESOLVE));
            let bare = powershell_acct_launch(Some("acct.exe"), &args, interactive);
            assert!(bare.contains("$acctBin = 'acct.exe'"));
            assert!(bare.contains(crate::discovery::WINDOWS_RESOLVE));
            assert!(auto.contains("Programs\\LoginFerry\\app\\acct.exe"));
            let path = r"C:\fixture's [Local]\AccountSwitcher\bin\acct.exe";
            let explicit = powershell_acct_launch(Some(path), &args, interactive);
            assert!(explicit.contains(&powershell_single_quote(path)));
            assert!(!explicit.contains(crate::discovery::WINDOWS_RESOLVE));
        }
    }

    #[test]
    fn private_local_trace_uses_verified_handle_and_exact_cleanup() {
        let trace = SshKeyTrace::new().unwrap();
        let file = trace.path().to_owned();
        let dir = file.parent().unwrap().to_owned();
        let key = "ssh-ed25519 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let mut writer = OpenOptions::new().append(true).open(&file).unwrap();
        writeln!(writer, "debug1: Server host key: {key}").unwrap();
        writer.flush().unwrap();
        drop(writer);
        assert_eq!(trace.host_keys(), Some(vec![key.into()]));
        drop(trace);
        assert!(!file.exists() && !dir.exists());
    }

    #[test]
    fn negotiated_key_trace_is_exact_and_complete() {
        let key = "ssh-ed25519 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let trace = format!("debug1: Server host key: {key}\ndebug1: Authenticated to fixture\n");
        assert_eq!(ssh_host_keys(trace.as_bytes()), Some(vec![key.into()]));
        assert_eq!(
            ssh_host_keys(trace.trim_end_matches('\n').as_bytes()),
            Some(vec![key.into()])
        );
        assert_eq!(
            ssh_host_keys(b"debug1: Server host key: incomplete"),
            Some(vec![])
        );
        assert!(ssh_host_keys(b"debug1: Server host key: invalid\n").is_none());
        assert!(ssh_host_keys(b"debug1: Server host certificate: ignored\n").is_none());
    }

    #[cfg(windows)]
    #[test]
    fn staged_process_waits_for_exact_ready_and_key_before_any_input() {
        let marker = "ACCT_PEER_READY synthetic-readiness";
        let key = "ssh-ed25519 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let payload = b"\0synthetic-only\r\n\xff";
        let home = tempfile::tempdir().unwrap();
        let sentinel = home.path().join("early-input");
        let runner =
            |reported: &str, trace_key: &str, stderr_text: &str, timeout: u64, emit: bool| {
                let trace_path = tempfile::NamedTempFile::new_in(home.path())
                    .unwrap()
                    .into_temp_path();
                let trace_file = File::open(&trace_path).unwrap();
                let script = format!(
                    r#"$ErrorActionPreference='Stop'
$raw=[Console]::OpenStandardInput()
$one=[byte[]]::new(1)
$first=$raw.ReadAsync($one,0,1)
if ($first.Wait(200)) {{ [IO.File]::WriteAllText({},'early'); exit 9 }}
if ({}) {{
    [IO.File]::AppendAllText({}, {}, [Text.Encoding]::ASCII)
    [Console]::Error.WriteLine({})
    [Console]::WriteLine({})
}}
$first.Wait()
if ($first.Result -ne 1) {{ exit 8 }}
$memory=[IO.MemoryStream]::new()
$memory.WriteByte($one[0]); $raw.CopyTo($memory)
$received=$memory.ToArray()
$out=[Console]::OpenStandardOutput(); $out.Write($received,0,$received.Length); $out.Flush()
"#,
                    powershell_single_quote(sentinel.to_str().unwrap()),
                    if emit { "$true" } else { "$false" },
                    powershell_single_quote(trace_path.to_str().unwrap()),
                    powershell_single_quote(&format!("debug1: Server host key: {trace_key}\n")),
                    powershell_single_quote(stderr_text),
                    powershell_single_quote(reported)
                );
                let mut command = hidden_command("powershell.exe");
                command.args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-EncodedCommand",
                    &powershell_encode(&script),
                ]);
                run_after_ready(
                    command,
                    marker,
                    &[key.to_owned()],
                    Some(TraceEvidence::Fixture(&trace_file)),
                    payload,
                    timeout,
                )
            };
        let actual = runner(marker, key, "", 15, true).unwrap();
        assert!(actual.success());
        assert_eq!(actual.stdout, [marker.as_bytes(), payload].concat());
        assert!(!sentinel.exists());
        let wrong_key = "ssh-ed25519 SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
        assert!(runner("ACCT_PEER_READY wrong", key, "", 15, true).is_err());
        assert!(runner(marker, wrong_key, "", 15, true).is_err());
        let spoof = format!(
            "debug1: Server host key: {key}\n{}",
            "synthetic spoof diagnostics ".repeat(600)
        );
        assert!(runner(marker, wrong_key, &spoof, 15, true).is_err());
        assert!(matches!(
            runner(marker, key, "", 2, false),
            Err(TransportError::Timeout(_))
        ));
        assert!(!sentinel.exists());
    }

    use super::*;

    #[cfg(windows)]
    #[test]
    fn system32_programs_use_native_path_separators() {
        let ssh = system32_path(r"C:\Windows", "OpenSSH/ssh.exe");
        assert_eq!(
            ssh.as_path(),
            Path::new(r"C:\Windows\System32\OpenSSH\ssh.exe")
        );
        let powershell = system32_path(r"C:\Windows", r"WindowsPowerShell/v1.0/powershell.exe");
        assert_eq!(
            powershell.as_path(),
            Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        );
        assert_eq!(
            system32_path(r"C:\Windows", "wsl.exe").as_path(),
            Path::new(r"C:\Windows\System32\wsl.exe")
        );
    }

    #[test]
    fn windows_system_programs_never_carry_forward_slashes() {
        for path in [
            ssh_program(),
            powershell_program(),
            wsl_program(),
            system_program("OpenSSH/ssh.exe", "ssh.exe"),
        ] {
            let text = path.to_string_lossy();
            assert!(!text.contains('/'), "{text}");
        }
    }

    #[test]
    fn quotes_posix_values_as_one_literal_word() {
        assert_eq!(shell_quote("plain"), "'plain'");
        assert_eq!(
            shell_quote("/a user's work; $(echo unsafe)"),
            r#"'/a user'"'"'s work; $(echo unsafe)'"#
        );
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn rejects_endpoint_tokens_that_could_split_or_extend_arguments() {
        assert_eq!(validate_endpoint_token("office-host"), Some("office-host"));
        assert_eq!(validate_endpoint_token("Debian"), Some("Debian"));
        assert_eq!(validate_endpoint_token(""), None);
        assert_eq!(validate_endpoint_token("-oProxyCommand=x"), None);
        assert_eq!(validate_endpoint_token("host name"), None);
        assert_eq!(validate_endpoint_token("host\nname"), None);
        assert_eq!(validate_endpoint_token("host\0name"), None);
    }

    #[test]
    fn quotes_windows_arguments_with_trailing_backslashes_and_quotes() {
        assert_eq!(windows_arg("-d"), "-d");
        assert_eq!(windows_arg("--exec"), "--exec");
        assert_eq!(windows_arg("plain"), "plain");
        assert_eq!(windows_arg(""), "\"\"");
        assert_eq!(windows_arg(r"C:\a b\"), "\"C:\\a b\\\\\"");
        assert_eq!(windows_arg(r#"say "hi""#), r#""say \"hi\"""#);
    }

    #[test]
    fn encodes_powershell_scripts_and_base64_vectors() {
        assert_eq!(powershell_encode(""), "");
        // "hi" in UTF-16LE is 68 00 69 00 -> "aABpAA==".
        assert_eq!(powershell_encode("hi"), "aABpAA==");
        assert_eq!(powershell_single_quote("it's"), "'it''s'");
        assert_eq!(
            powershell_invocation(
                r"C:\Program Files\acct\acct.exe",
                &["accounts".into(), "a'b;c".into()]
            ),
            r"$ErrorActionPreference = 'Stop'; & 'C:\Program Files\acct\acct.exe' 'accounts' 'a''b;c'"
        );
    }

    #[test]
    fn captures_both_streams_and_exit_codes() {
        #[cfg(unix)]
        let command = {
            let mut command = hidden_command("sh");
            command.args(["-c", "printf out; printf err >&2; exit 5"]);
            command
        };
        #[cfg(windows)]
        let command = {
            let mut command = hidden_command("cmd.exe");
            command.args(["/d", "/c", "echo out& echo err 1>&2 & exit /b 5"]);
            command
        };
        let output = run(command, 20).expect("command runs");
        assert_eq!(output.exit_code, Some(5));
        assert!(String::from_utf8_lossy(&output.stdout).contains("out"));
        assert!(String::from_utf8_lossy(&output.stderr).contains("err"));
        assert!(!output.success());
    }

    #[test]
    fn writes_stdin_from_a_thread_so_a_large_payload_never_deadlocks() {
        #[cfg(unix)]
        let command = {
            let mut command = hidden_command("sh");
            command.args(["-c", "cat"]);
            command
        };
        #[cfg(windows)]
        let command = {
            let encoded = powershell_encode("[Console]::Out.Write([Console]::In.ReadToEnd())");
            let mut command = hidden_command(powershell_program());
            command.args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                &encoded,
            ]);
            command
        };
        // Larger than any pipe buffer, so the writer and the drain loop must interleave.
        let payload = "x".repeat(200 * 1024);
        let output = run_with_stdin(command, payload.as_bytes(), 30).expect("stdin is copied");
        assert_eq!(output.exit_code, Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            stdout.trim_end().len(),
            payload.trim_end().len(),
            "captured {} bytes",
            stdout.len()
        );
        assert!(stdout.trim_end().bytes().all(|byte| byte == b'x'));
    }

    #[test]
    fn a_child_that_ignores_its_stdin_still_reports_its_exit_code() {
        #[cfg(unix)]
        let command = {
            let mut command = hidden_command("sh");
            command.args(["-c", "exit 3"]);
            command
        };
        #[cfg(windows)]
        let command = {
            let mut command = hidden_command(system_program("cmd.exe", "cmd.exe"));
            command.args(["/d", "/v:off", "/c", "exit 3"]);
            command
        };
        let payload = "x".repeat(200 * 1024);
        let output = run_with_stdin(command, payload.as_bytes(), 30).expect("command runs");
        assert_eq!(output.exit_code, Some(3));
    }

    #[test]
    fn a_successful_child_that_closes_stdin_early_fails_the_write() {
        #[cfg(unix)]
        let command = {
            let mut command = hidden_command("sh");
            command.args(["-c", "exit 0"]);
            command
        };
        #[cfg(windows)]
        let command = {
            let mut command = hidden_command(system_program("cmd.exe", "cmd.exe"));
            command.args(["/d", "/v:off", "/c", "exit 0"]);
            command
        };
        // Larger than any pipe buffer, so the child must exit before the payload is written.
        let payload = "x".repeat(1024 * 1024);
        let error = run_with_stdin(command, payload.as_bytes(), 30)
            .expect_err("a truncated stdin write cannot pass as success");
        assert!(error.to_string().contains("stdin"), "{error}");
    }

    #[test]
    fn times_out_and_kills_the_child() {
        #[cfg(unix)]
        let command = {
            let mut command = hidden_command("sh");
            command.args(["-c", "sleep 30"]);
            command
        };
        #[cfg(windows)]
        let command = {
            let mut command = hidden_command("cmd.exe");
            command.args(["/d", "/c", "ping -n 30 127.0.0.1 >nul"]);
            command
        };
        let start = Instant::now();
        let error = run(command, 1).expect_err("command times out");
        assert!(matches!(error, TransportError::Timeout(1)));
        assert!(start.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn reports_a_missing_program_as_io() {
        let error = run(hidden_command("acct-transport-missing-program"), 5)
            .expect_err("missing program fails");
        assert!(matches!(error, TransportError::Io(_)));
    }

    #[test]
    fn oversized_output_stops_the_process_before_its_timeout() {
        #[cfg(unix)]
        let command = hidden_command("yes");
        #[cfg(windows)]
        let command = {
            let mut command = hidden_command(powershell_program());
            command.args([
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                &powershell_encode(
                    "$block = 'x' * 65536; while ($true) { [Console]::Error.Write($block) }",
                ),
            ]);
            command
        };
        let started = Instant::now();
        let error = run(command, 20).expect_err("oversized stream");
        assert!(error.to_string().contains("capture limit"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(15));
    }

    #[test]
    fn refuses_complete_looking_output_while_a_descendant_holds_a_pipe() {
        #[cfg(unix)]
        let command = {
            let mut command = hidden_command("sh");
            command.args(["-c", "sleep 30 & printf complete"]);
            command
        };
        #[cfg(windows)]
        let command = {
            let binary = powershell_program();
            let mut command = hidden_command(&binary);
            let script = format!(
                "$info = New-Object Diagnostics.ProcessStartInfo\n\
                 $info.FileName = {}\n\
                 $info.Arguments = '-NoProfile -Command Start-Sleep -Seconds 30'\n\
                 $info.UseShellExecute = $false\n\
                 $null = [Diagnostics.Process]::Start($info)\n\
                 [Console]::WriteLine('complete')",
                powershell_single_quote(binary.to_str().unwrap()),
            );
            command.args(["-NoProfile", "-EncodedCommand", &powershell_encode(&script)]);
            command
        };
        let started = Instant::now();
        let error = run(command, 20).expect_err("pipe remains open");
        assert!(error.to_string().contains("pipes still open"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(15));
    }
}

#[cfg(all(test, windows))]
#[test]
#[allow(clippy::zombie_processes)] // This finite Windows fixture must exit before its child.
fn local_handoff_process_fixture() {
    use std::os::windows::{io::AsRawHandle, process::CommandExt};
    use windows_sys::Win32::{
        Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE},
        System::Threading::{CREATE_BREAKAWAY_FROM_JOB, CREATE_NO_WINDOW},
    };
    let Ok(mode) = std::env::var("LOGIN_FERRY_HANDOFF_TEST_MODE") else {
        return;
    };
    let marker = std::env::var_os("LOGIN_FERRY_HANDOFF_TEST_MARKER").expect("synthetic marker");
    if mode == "child" {
        // Finite no-provider fixture. If the transport kills the wrong Job
        // tree this late marker cannot be created.
        std::thread::sleep(Duration::from_millis(1700));
        std::fs::write(marker, b"completed").unwrap();
        return;
    }
    for handle in [
        std::io::stdin().as_raw_handle(),
        std::io::stdout().as_raw_handle(),
        std::io::stderr().as_raw_handle(),
    ] {
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            assert_ne!(
                unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) },
                0
            );
        }
    }
    let mut child = Command::new(std::env::current_exe().unwrap());
    child
        .args([
            "--exact",
            "process::local_handoff_process_fixture",
            "--nocapture",
        ])
        .env("LOGIN_FERRY_HANDOFF_TEST_MODE", "child")
        .env("LOGIN_FERRY_HANDOFF_TEST_MARKER", &marker)
        .env_remove("LOGIN_FERRY_LOCAL_HANDOFF")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if mode == "escape" {
        assert_eq!(
            std::env::var_os("LOGIN_FERRY_LOCAL_HANDOFF").as_deref(),
            Some(OsStr::new("1"))
        );
        child.creation_flags(CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB);
    } else {
        child.creation_flags(CREATE_NO_WINDOW);
    }
    child.spawn().expect("finite synthetic child");
}

#[cfg(all(test, windows))]
#[test]
fn bounded_query_reaps_child_and_explicit_local_handoff_survives_parent_exit() {
    let root = tempfile::tempdir().unwrap();
    let marker = root.path().join("completion.marker");
    let fixture = |mode: &str| {
        let mut cmd = hidden_command(std::env::current_exe().unwrap());
        cmd.args([
            "--exact",
            "process::local_handoff_process_fixture",
            "--nocapture",
        ])
        .env("LOGIN_FERRY_HANDOFF_TEST_MODE", mode)
        .env("LOGIN_FERRY_HANDOFF_TEST_MARKER", &marker);
        cmd
    };
    // Even a helper with its stdout and stderr closed stays inside a normal
    // query Job and must not survive the request.
    assert!(run(fixture("bounded"), 10).unwrap().success());
    std::thread::sleep(Duration::from_millis(2050));
    assert!(
        !marker.exists(),
        "bounded query left a child outside supervision"
    );
    // Only an expressly authorized task can leave the bounded Job and finish
    // after the short-lived acct-like root process already returned.
    let reply = run_with_local_handoff(fixture("escape"), 10).unwrap();
    assert!(
        reply.success(),
        "synthetic launch was not confirmed: {}",
        reply.stderr_text()
    );
    let start = Instant::now();
    while !marker.exists() && start.elapsed() < Duration::from_secs(4) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(std::fs::read(marker).unwrap(), b"completed");
}

#[cfg(all(test, unix))]
#[test]
fn stdin_inherited_by_a_helper_cannot_keep_the_writer_alive_after_exit() {
    let mut command = hidden_command("sh");
    command.args(["-c", "exec 3<&0; sleep 15 <&3 >/dev/null 2>&1 & exit 0"]);
    let start = Instant::now();
    assert!(run_with_stdin(command, &vec![b'x'; 1024 * 1024], 2).is_err());
    assert!(start.elapsed() < Duration::from_secs(5));
}
