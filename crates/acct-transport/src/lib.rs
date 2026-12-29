//! Cross-machine orchestration for `acct`: local, WSL and SSH transports.
//!
//! This crate is the only layer that knows how to reach another machine. It depends on
//! `acct-protocol` for the wire types and never on `acct-core`, so the desktop shell and any
//! other control plane can drive remote `acct --json` without linking local business logic.

pub mod chrome;
pub mod client;
pub mod discovery;
mod evidence;
pub mod fleet;
pub mod install;
pub mod peer_bootstrap;
pub mod process;
pub mod redact;
pub mod terminal;

#[cfg(test)]
mod test_support;

use std::{
    env,
    ffi::OsString,
    io,
    path::{Path, PathBuf},
};

use acct_protocol::ExitCode;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use process::DEFAULT_TIMEOUT_SECS;

/// The machine a command runs on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NodeTarget {
    Local,
    Ssh {
        host: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user: Option<String>,
    },
    Wsl {
        distribution: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user: Option<String>,
    },
}

impl NodeTarget {
    /// Short kind name used in ids and diagnostics.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Ssh { .. } => "ssh",
            Self::Wsl { .. } => "wsl",
        }
    }

    /// Human readable endpoint, never including credentials.
    pub fn endpoint(&self) -> String {
        match self {
            Self::Local => "local".into(),
            Self::Ssh { host, user } => match user {
                Some(user) => format!("{user}@{host}"),
                None => host.clone(),
            },
            Self::Wsl { distribution, user } => match user {
                Some(user) => format!("wsl://{user}@{distribution}"),
                None => format!("wsl://{distribution}"),
            },
        }
    }

    /// Reject a target whose fields could be read as extra command-line options.
    pub fn validate(&self) -> Result<(), TransportError> {
        match self {
            Self::Local => Ok(()),
            Self::Ssh { host, user } => {
                if !process::valid_ssh_host(host) {
                    return Err(TransportError::invalid_target("invalid SSH host"));
                }
                if user
                    .as_deref()
                    .is_some_and(|user| !process::valid_user(user))
                {
                    return Err(TransportError::invalid_target("invalid SSH user"));
                }
                Ok(())
            }
            Self::Wsl { distribution, user } => {
                if process::validate_endpoint_token(distribution).is_none() {
                    return Err(TransportError::invalid_target(
                        "invalid WSL distribution name",
                    ));
                }
                if user
                    .as_deref()
                    .is_some_and(|user| !process::valid_user(user))
                {
                    return Err(TransportError::invalid_target("invalid WSL user"));
                }
                Ok(())
            }
        }
    }
}

/// One machine the desktop app manages. `os_hint` selects the remote shell dialect for SSH.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedNode {
    /// Stable identifier used by persisted configuration and the UI.
    pub id: String,
    /// Display name.
    pub name: String,
    pub target: NodeTarget,
    /// Path to `acct` on the target machine; `None` means `acct` on `PATH`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acct_bin: Option<String>,
    /// `"windows"` or `"linux"`; selects the SSH shell dialect and is informational otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_hint: Option<String>,
    /// Disabled nodes are skipped by the fleet and discovery views.
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    /// Free-form grouping label for the UI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

fn enabled_by_default() -> bool {
    true
}

impl ManagedNode {
    pub fn new(id: impl Into<String>, name: impl Into<String>, target: NodeTarget) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            target,
            acct_bin: None,
            os_hint: None,
            enabled: true,
            group: None,
        }
    }

    pub fn acct_bin_path(&self) -> Option<PathBuf> {
        self.acct_bin
            .as_deref()
            .filter(|bin| !bin.trim().is_empty())
            .map(PathBuf::from)
    }

    /// True when the hint names Windows, so SSH must use the PowerShell dialect.
    pub fn windows_hint(&self) -> bool {
        windows_shell(self.os_hint.as_deref())
    }
}

/// One `acct` invocation, without a shell in between.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecRequest {
    /// Arguments passed to `acct` verbatim, in order.
    pub args: Vec<OsString>,
    /// Override for the `acct` executable; `None` uses the transport default.
    pub acct_bin: Option<PathBuf>,
    /// Timeout for this call; `None` uses [`DEFAULT_TIMEOUT_SECS`].
    pub timeout_secs: Option<u64>,
    // Only typed LocalTransport user-requested application start/resume may
    // hand off a specific descendant. Arbitrary invocations remain bounded.
    pub(crate) local_handoff: bool,
}

impl ExecRequest {
    pub fn new(args: impl IntoIterator<Item = impl Into<OsString>>) -> Self {
        Self {
            args: args.into_iter().map(Into::into).collect(),
            acct_bin: None,
            timeout_secs: None,
            local_handoff: false,
        }
    }

    pub fn with_acct_bin(mut self, acct_bin: Option<PathBuf>) -> Self {
        self.acct_bin = acct_bin;
        self
    }

    pub fn with_timeout(mut self, timeout_secs: Option<u64>) -> Self {
        self.timeout_secs = timeout_secs;
        self
    }

    /// Timeout to apply, defaulting to [`DEFAULT_TIMEOUT_SECS`].
    pub fn resolved_timeout_secs(&self) -> u64 {
        self.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS).max(1)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ExecOutput {
    /// Absent if the process terminated without an exit code.
    pub exit_code: Option<i32>,
    /// Raw stdout; callers parse it as the `acct` JSON envelope.
    pub stdout: Vec<u8>,
    /// Raw stderr; always redact before showing it.
    pub stderr: Vec<u8>,
}

impl std::fmt::Debug for ExecOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecOutput")
            .field("exit_code", &self.exit_code)
            .field("stdout_bytes", &self.stdout.len())
            .field("stderr_bytes", &self.stderr.len())
            .finish()
    }
}

impl ExecOutput {
    pub fn success(&self) -> bool {
        self.exit_code == Some(ExitCode::Success as i32)
    }

    /// Redacted stdout, safe to show in diagnostics.
    pub fn stdout_text(&self) -> String {
        redact::redact_bytes(&self.stdout)
    }

    /// Redacted stderr, safe to show in diagnostics.
    pub fn stderr_text(&self) -> String {
        redact::redact_bytes(&self.stderr)
    }
}

/// Redacted diagnostics for device probes and failed installs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TechnicalDetails {
    pub message: String,
    pub http_status: Option<u16>,
    pub exit_code: Option<i32>,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
}

/// A transport failure. Every variant that carries external text redacts it first; build those
/// variants through the constructors so the invariant holds.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("this transport does not support the requested target")]
    UnsupportedTarget,
    #[error("invalid target: {0}")]
    InvalidTarget(String),
    #[error("command timed out after {0}s")]
    Timeout(u64),
    #[error("failed to run a command: {0}")]
    Io(String),
    #[error("{message}")]
    Protocol { message: String, stderr: String },
    #[error("{message}")]
    CommandFailed {
        message: String,
        exit_code: Option<i32>,
        stdout: String,
        stderr: String,
    },
    #[error("{message} (HTTP {status})")]
    Http { message: String, status: u16 },
    #[error("{0}")]
    MissingReleaseAsset(String),
    #[error("could not open a terminal: {0}")]
    TerminalFailed(String),
    /// A typed client attempted a call; retain bounded, redacted receipt evidence.
    #[error("{error}")]
    Call {
        #[source]
        error: Box<TransportError>,
        evidence: Vec<evidence::CallEvidence>,
    },
}

impl From<io::Error> for TransportError {
    fn from(error: io::Error) -> Self {
        Self::Io(redact::redact_text(&error.to_string(), &[]))
    }
}

impl TransportError {
    /// Original kind for callers which classify transport failures.
    pub fn root_cause(&self) -> &Self {
        match self {
            Self::Call { error, .. } => error.root_cause(),
            error => error,
        }
    }

    pub fn evidence(&self) -> &[evidence::CallEvidence] {
        match self {
            Self::Call { evidence, .. } => evidence,
            _ => &[],
        }
    }

    pub(crate) fn with_evidence(self, mut prior: Vec<evidence::CallEvidence>) -> Self {
        match self {
            Self::Call { error, evidence } => {
                prior.extend(evidence);
                Self::Call {
                    error,
                    evidence: prior,
                }
            }
            error => Self::Call {
                error: Box::new(error),
                evidence: prior,
            },
        }
    }

    pub fn invalid_target(message: impl AsRef<str>) -> Self {
        Self::InvalidTarget(redact::redact_text(message.as_ref(), &[]))
    }

    pub fn protocol(message: impl AsRef<str>, stderr: impl AsRef<str>) -> Self {
        Self::Protocol {
            message: redact::redact_text(message.as_ref(), &[]),
            stderr: redact::redact_text(stderr.as_ref(), &[]),
        }
    }

    pub fn terminal_failed(message: impl AsRef<str>) -> Self {
        Self::TerminalFailed(redact::redact_text(message.as_ref(), &[]))
    }

    pub(crate) fn command_failed(message: impl AsRef<str>, output: &ExecOutput) -> Self {
        // The general redactor deliberately hides values following "key",
        // including words in SSH diagnostics. Retain the typed trust reason
        // from the raw stream before redaction, never the raw reason text.
        let message = message.as_ref();
        let trust = if message == "SSH connection failed" {
            evidence::ssh_boundary_error(output.exit_code, &String::from_utf8_lossy(&output.stderr))
        } else {
            None
        };
        let error = Self::CommandFailed {
            message: redact::redact_text(message, &[]),
            exit_code: output.exit_code,
            stdout: output.stdout_text(),
            stderr: output.stderr_text(),
        };
        if let Some((code, message)) = trust {
            let mut proof = evidence::CallEvidence::failed_attempt(None, &error, false);
            proof.error = Some(evidence::fixed_error(code, message));
            error.with_evidence(vec![proof])
        } else {
            error
        }
    }

    pub fn technical_details(&self) -> TechnicalDetails {
        fn excerpt(text: &str) -> Option<String> {
            let text = redact::redact_text(text, &[]);
            let text = text.trim();
            (!text.is_empty()).then(|| text.chars().take(4096).collect())
        }
        let mut details = TechnicalDetails {
            message: redact::redact_text(&self.to_string(), &[]),
            http_status: None,
            exit_code: None,
            stdout: None,
            stderr: None,
        };
        match self.root_cause() {
            Self::Protocol { stderr, .. } => details.stderr = excerpt(stderr),
            Self::CommandFailed {
                exit_code,
                stdout,
                stderr,
                ..
            } => {
                details.exit_code = *exit_code;
                details.stdout = excerpt(stdout);
                details.stderr = excerpt(stderr);
            }
            Self::Http { status, .. } => details.http_status = Some(*status),
            _ => {}
        }
        details
    }

    fn redacted(self) -> Self {
        match self {
            Self::InvalidTarget(message) => Self::invalid_target(message),
            Self::Io(message) => Self::Io(redact::redact_text(&message, &[])),
            Self::Protocol { message, stderr } => Self::protocol(message, stderr),
            Self::CommandFailed {
                message,
                exit_code,
                stdout,
                stderr,
            } => Self::CommandFailed {
                message: redact::redact_text(&message, &[]),
                exit_code,
                stdout: redact::redact_text(&stdout, &[]),
                stderr: redact::redact_text(&stderr, &[]),
            },
            Self::TerminalFailed(message) => Self::terminal_failed(message),
            Self::Call { error, evidence } => Self::Call {
                error: Box::new(error.redacted()),
                evidence,
            },
            error => error,
        }
    }
}

/// Execute `acct` on a target machine.
pub trait Transport: Send + Sync {
    /// Run `acct` on `target` with no shell in between.
    fn exec(
        &self,
        target: &NodeTarget,
        request: &ExecRequest,
    ) -> Result<ExecOutput, TransportError>;

    /// Run `acct` for a managed node, so the transport can honour the node's OS hint.
    fn exec_on(
        &self,
        node: &ManagedNode,
        request: &ExecRequest,
    ) -> Result<ExecOutput, TransportError> {
        self.exec(&node.target, request)
    }

    /// Sensitive input is never attached to a serializable request or sent to a remote node.
    fn exec_local_with_stdin(
        &self,
        _request: &ExecRequest,
        _input: &[u8],
    ) -> Result<ExecOutput, TransportError> {
        Err(TransportError::UnsupportedTarget)
    }

    /// Run a trusted, read-only shell command on `target`, used for device discovery.
    ///
    /// The script is generated by this crate. Configured paths must be passed as quoted literals.
    fn exec_script(
        &self,
        _target: &NodeTarget,
        _script: &str,
        _timeout_secs: u64,
    ) -> Result<ExecOutput, TransportError> {
        Err(TransportError::UnsupportedTarget)
    }

    /// Read the scoped preflight and its negotiated, strictly trusted SSH server
    /// key trace. No generic shell fallback is permitted for peer bootstrap.
    #[doc(hidden)]
    fn exec_peer_scope_probe(
        &self,
        _target: &NodeTarget,
        _script: &str,
        _timeout_secs: u64,
    ) -> Result<peer_bootstrap::SshScopeReply, TransportError> {
        Err(TransportError::UnsupportedTarget)
    }

    /// Only the peer module can construct the opaque scoped command. Its payload
    /// is withheld until readiness and the same negotiated SSH keys are verified.
    #[doc(hidden)]
    fn exec_peer_with_stdin(
        &self,
        _target: &NodeTarget,
        _command: &peer_bootstrap::PeerStdinCommand,
        _stdin: &[u8],
        _timeout_secs: u64,
    ) -> Result<ExecOutput, TransportError> {
        Err(TransportError::UnsupportedTarget)
    }

    /// Run a trusted shell command on `target`, feeding `stdin` to it.
    ///
    /// Only the release installer and the bounded peer SSH bootstrap use this:
    /// scripts are fixed, internally constructed operations. Input is an archive/binary
    /// or an exact one-time invitation, not shell syntax.
    ///
    /// `stdin` is either the `acct` binary or its base64 encoding, never shell syntax.
    fn exec_script_with_stdin(
        &self,
        _target: &NodeTarget,
        _script: &str,
        _stdin: &[u8],
        _timeout_secs: u64,
    ) -> Result<ExecOutput, TransportError> {
        Err(TransportError::UnsupportedTarget)
    }
}

fn acct_program_name() -> &'static str {
    if cfg!(windows) {
        "acct.exe"
    } else {
        "acct"
    }
}

/// Resolve the `acct` binary that lives next to the running executable.
fn sibling_acct() -> Option<PathBuf> {
    let executable = env::current_exe().ok()?;
    let candidate = executable.parent()?.join(acct_program_name());
    process::executable(&candidate).then(|| std::path::absolute(&candidate).unwrap_or(candidate))
}

/// The Windows standalone CLI installer still writes AccountSwitcher/bin.
/// Fresh LoginFerry desktop installs carry their own companion CLI in app.
#[cfg(windows)]
fn installed_windows_acct(root: &Path) -> Option<PathBuf> {
    [
        root.join("AccountSwitcher").join("bin").join("acct.exe"),
        root.join("Programs")
            .join("LoginFerry")
            .join("app")
            .join("acct.exe"),
    ]
    .into_iter()
    .filter(|path| acct_path_guard::checked_metadata(path, None).is_ok())
    .find(|candidate| process::executable(candidate))
    .map(|candidate| std::path::absolute(&candidate).unwrap_or(candidate))
}

#[cfg(windows)]
fn installed_acct() -> Option<PathBuf> {
    installed_windows_acct(&PathBuf::from(env::var_os("LOCALAPPDATA")?))
}

#[cfg(not(windows))]
fn installed_acct() -> Option<PathBuf> {
    let candidate = PathBuf::from(env::var_os("HOME")?).join(".local/bin/acct");
    acct_path_guard::checked_metadata(&candidate, None).ok()?;
    process::executable(&candidate).then(|| std::path::absolute(&candidate).unwrap_or(candidate))
}

/// Resolve exactly the file at `path`, without a sibling, `PATH` or per-user fallback.
///
/// A post-install check must fail when that exact path is missing, instead of accepting a
/// different `acct` that happens to win on `PATH`.
pub(crate) fn exact_acct_path(path: &Path) -> Option<PathBuf> {
    process::executable(path)
        .then(|| std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf()))
}

fn locate_acct(candidate: &Path) -> Option<PathBuf> {
    let found = if candidate.components().count() > 1 {
        exact_acct_path(candidate)
    } else {
        process::find_in_path(candidate.to_str()?)
    };
    found.filter(|bin| {
        !cfg!(windows)
            || bin
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    })
}

/// Run `acct` on this machine without a shell.
#[derive(Debug, Clone, Default)]
pub struct LocalTransport {
    acct_bin: Option<PathBuf>,
}

impl LocalTransport {
    pub fn new(acct_bin: Option<PathBuf>) -> Self {
        Self { acct_bin }
    }

    /// Resolution order: request path, configured path, the directory of this executable.
    /// Windows then prefers the per-user standalone CLI, new desktop companion, and PATH;
    /// Unix retains PATH before the per-user ~/.local/bin/acct.
    ///
    /// An explicitly configured path is authoritative: when it is missing or not executable the
    /// call fails instead of silently running a different `acct` than the user asked for.
    pub fn resolve(&self, requested: Option<&Path>) -> Result<PathBuf, TransportError> {
        let explicit = requested
            .into_iter()
            .chain(self.acct_bin.as_deref())
            .find(|candidate| !candidate.as_os_str().is_empty());
        if let Some(candidate) = explicit {
            return locate_acct(candidate).ok_or_else(|| {
                TransportError::invalid_target(format!(
                    "the configured acct executable cannot be run: {}",
                    candidate.display()
                ))
            });
        }
        let path = || process::find_in_path(acct_program_name());
        let found = if cfg!(windows) {
            sibling_acct().or_else(installed_acct).or_else(path)
        } else {
            sibling_acct().or_else(path).or_else(installed_acct)
        };
        found.ok_or_else(|| TransportError::invalid_target("could not locate the acct executable"))
    }

    fn run(&self, request: &ExecRequest) -> Result<ExecOutput, TransportError> {
        let program = self.resolve(request.acct_bin.as_deref())?;
        let mut command = process::hidden_command(&program);
        command.args(&request.args);
        if request.local_handoff {
            process::run_with_local_handoff(command, request.resolved_timeout_secs())
        } else {
            command.env_remove("LOGIN_FERRY_LOCAL_HANDOFF");
            process::run(command, request.resolved_timeout_secs())
        }
    }
}

impl Transport for LocalTransport {
    fn exec_local_with_stdin(
        &self,
        request: &ExecRequest,
        input: &[u8],
    ) -> Result<ExecOutput, TransportError> {
        let program = self.resolve(request.acct_bin.as_deref())?;
        let mut command = process::hidden_command(&program);
        command
            .args(&request.args)
            .env_remove("LOGIN_FERRY_LOCAL_HANDOFF");
        process::run_with_stdin(command, input, request.resolved_timeout_secs())
    }

    fn exec(
        &self,
        target: &NodeTarget,
        request: &ExecRequest,
    ) -> Result<ExecOutput, TransportError> {
        if !matches!(target, NodeTarget::Local) {
            return Err(TransportError::UnsupportedTarget);
        }
        self.run(request)
    }
}

/// `wsl.exe` arguments that select a distribution (and optional user) only.
pub fn wsl_distribution_arguments(target: &NodeTarget) -> Result<Vec<OsString>, TransportError> {
    let NodeTarget::Wsl { distribution, user } = target else {
        return Err(TransportError::UnsupportedTarget);
    };
    target.validate()?;
    let mut args = vec![OsString::from("-d"), OsString::from(distribution.as_str())];
    if let Some(user) = user {
        args.extend([OsString::from("-u"), OsString::from(user.as_str())]);
    }
    Ok(args)
}

/// `ssh` arguments for an interactive session.
///
/// The hardening matches [`SSH_SAFE_OPTIONS`] except that a TTY is requested (`-t`) and
/// `BatchMode` is left off, so the remote `acct` login flow can still prompt for a password or
/// keyboard-interactive challenge.
pub fn ssh_interactive_arguments(target: &NodeTarget) -> Result<Vec<OsString>, TransportError> {
    let NodeTarget::Ssh { host, user } = target else {
        return Err(TransportError::UnsupportedTarget);
    };
    target.validate()?;
    let mut args = SSH_INTERACTIVE_OPTIONS
        .iter()
        .map(OsString::from)
        .collect::<Vec<_>>();
    if let Some(user) = user {
        args.extend([OsString::from("-l"), OsString::from(user.as_str())]);
    }
    args.extend([OsString::from("--"), OsString::from(host.as_str())]);
    Ok(args)
}

/// `sh -c` entry that prepends the usual per-user install directory and forwards every
/// argument verbatim, so no argument is ever parsed as shell syntax.
const WSL_ENTRY: &str = r#"PATH="$HOME/.local/bin:$PATH" exec "$@""#;

/// Run `acct` inside a WSL distribution.
#[derive(Debug, Clone)]
pub struct WslTransport {
    program: PathBuf,
}

impl Default for WslTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl WslTransport {
    pub fn new() -> Self {
        Self {
            program: process::wsl_program(),
        }
    }

    pub fn with_program(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }

    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Build the full `wsl.exe` argument vector for one request.
    pub fn arguments(
        target: &NodeTarget,
        request: &ExecRequest,
    ) -> Result<Vec<OsString>, TransportError> {
        let mut args = wsl_distribution_arguments(target)?;
        args.extend(
            ["--exec", "/bin/sh", "-c", WSL_ENTRY, "_"]
                .into_iter()
                .map(OsString::from),
        );
        args.push(OsString::from(remote_acct_bin(
            request.acct_bin.as_deref(),
            false,
        )?));
        for arg in &request.args {
            args.push(OsString::from(process::command_text(arg)?));
        }
        Ok(args)
    }

    fn run(
        &self,
        target: &NodeTarget,
        request: &ExecRequest,
    ) -> Result<ExecOutput, TransportError> {
        let args = Self::arguments(target, request)?;
        let mut command = process::hidden_command(&self.program);
        command.args(args);
        process::run(command, request.resolved_timeout_secs())
    }

    fn script_arguments(
        target: &NodeTarget,
        script: &str,
    ) -> Result<Vec<OsString>, TransportError> {
        let mut args = wsl_distribution_arguments(target)?;
        args.extend(
            ["--exec", "/bin/sh", "-c", script]
                .into_iter()
                .map(OsString::from),
        );
        Ok(args)
    }
}

impl Transport for WslTransport {
    fn exec(
        &self,
        target: &NodeTarget,
        request: &ExecRequest,
    ) -> Result<ExecOutput, TransportError> {
        self.run(target, request)
    }

    fn exec_script(
        &self,
        target: &NodeTarget,
        script: &str,
        timeout_secs: u64,
    ) -> Result<ExecOutput, TransportError> {
        let args = Self::script_arguments(target, script)?;
        let mut command = process::hidden_command(&self.program);
        command.args(args);
        process::run(command, timeout_secs)
    }

    fn exec_script_with_stdin(
        &self,
        target: &NodeTarget,
        script: &str,
        stdin: &[u8],
        timeout_secs: u64,
    ) -> Result<ExecOutput, TransportError> {
        let args = Self::script_arguments(target, script)?;
        let mut command = process::hidden_command(&self.program);
        command.args(args);
        process::run_with_stdin(command, stdin, timeout_secs)
    }
}

/// Options for managed SSH connections, which may use the user's SSH configuration.
pub const SSH_SAFE_OPTIONS: &[&str] = &[
    "-T",
    "-o",
    "BatchMode=yes",
    "-o",
    "ConnectTimeout=8",
    "-o",
    "StrictHostKeyChecking=yes",
    "-o",
    "UpdateHostKeys=no",
    "-o",
    "ControlMaster=no",
    "-o",
    "ControlPath=none",
    "-o",
    "ClearAllForwardings=yes",
    "-o",
    "ForwardAgent=no",
    "-o",
    "ForwardX11=no",
    "-o",
    "EscapeChar=none",
    "-o",
    "PermitLocalCommand=no",
    "-o",
    "RemoteCommand=none",
    "-o",
    "ServerAliveInterval=15",
    "-o",
    "ServerAliveCountMax=3",
];

/// Options for an interactive SSH terminal: [`SSH_SAFE_OPTIONS`] without `-T`/`BatchMode`, so
/// password and keyboard-interactive prompts still work.
pub const SSH_INTERACTIVE_OPTIONS: &[&str] = &[
    "-t",
    "-o",
    "ConnectTimeout=8",
    "-o",
    "StrictHostKeyChecking=yes",
    "-o",
    "UpdateHostKeys=no",
    "-o",
    "ControlMaster=no",
    "-o",
    "ControlPath=none",
    "-o",
    "ClearAllForwardings=yes",
    "-o",
    "ForwardAgent=no",
    "-o",
    "ForwardX11=no",
    "-o",
    "EscapeChar=none",
    "-o",
    "PermitLocalCommand=no",
    "-o",
    "RemoteCommand=none",
    "-o",
    "ServerAliveInterval=15",
    "-o",
    "ServerAliveCountMax=3",
];

/// Run `acct` over SSH.
#[derive(Debug, Clone, Default)]
pub struct SshTransport {
    program: Option<PathBuf>,
    os_hint: Option<String>,
}

impl SshTransport {
    pub fn new() -> Self {
        Self {
            program: None,
            os_hint: None,
        }
    }

    pub fn with_program(program: impl Into<PathBuf>) -> Self {
        Self {
            program: Some(program.into()),
            os_hint: None,
        }
    }

    /// Default shell dialect for targets without a node-level hint.
    pub fn with_os_hint(mut self, os_hint: Option<&str>) -> Self {
        self.os_hint = os_hint.map(str::to_owned);
        self
    }

    pub fn program(&self) -> PathBuf {
        self.program.clone().unwrap_or_else(process::ssh_program)
    }

    /// Build the full `ssh` argument vector for one request.
    pub fn arguments(
        target: &NodeTarget,
        os_hint: Option<&str>,
        request: &ExecRequest,
    ) -> Result<Vec<OsString>, TransportError> {
        let NodeTarget::Ssh { host, user } = target else {
            return Err(TransportError::UnsupportedTarget);
        };
        target.validate()?;
        let bin = ssh_acct_bin(request.acct_bin.as_deref(), os_hint)?;
        let remote_args = process::command_strings(&request.args)?;
        let mut args = SSH_SAFE_OPTIONS
            .iter()
            .map(OsString::from)
            .collect::<Vec<_>>();
        if let Some(user) = user {
            args.extend([OsString::from("-l"), OsString::from(user.as_str())]);
        }
        args.extend([OsString::from("--"), OsString::from(host.as_str())]);
        let command = if windows_shell(os_hint) {
            let configured = request.acct_bin.as_ref().map(|_| bin);
            let command = windows_remote_launch_selected(configured, &remote_args, false);
            if via_wsl(os_hint) {
                windows_via_wsl(&command)
            } else {
                command
            }
        } else {
            remote_command(bin, &remote_args, os_hint)
        };
        args.push(OsString::from(command));
        Ok(args)
    }

    fn run(
        &self,
        target: &NodeTarget,
        os_hint: Option<&str>,
        request: &ExecRequest,
    ) -> Result<ExecOutput, TransportError> {
        let args = Self::arguments(target, os_hint, request)?;
        let mut command = process::hidden_command(self.program());
        command.args(args);
        let output = process::run(command, request.resolved_timeout_secs())?;
        if output.exit_code == Some(255) {
            return Err(TransportError::command_failed(
                "SSH connection failed",
                &output,
            ));
        }
        Ok(output)
    }

    fn script_arguments(
        target: &NodeTarget,
        script: &str,
    ) -> Result<Vec<OsString>, TransportError> {
        let NodeTarget::Ssh { host, user } = target else {
            return Err(TransportError::UnsupportedTarget);
        };
        target.validate()?;
        // Discovery reads the user's SSH configuration, so an alias that only works through a
        // `HostName`/`User`/`Port`/`IdentityFile` block probes the same endpoint that
        // `exec` connects to.
        let mut args = SSH_SAFE_OPTIONS
            .iter()
            .map(OsString::from)
            .collect::<Vec<_>>();
        if let Some(user) = user {
            args.extend([OsString::from("-l"), OsString::from(user.as_str())]);
        }
        args.extend([
            OsString::from("--"),
            OsString::from(host.as_str()),
            OsString::from(script),
        ]);
        Ok(args)
    }
}

impl Transport for SshTransport {
    fn exec(
        &self,
        target: &NodeTarget,
        request: &ExecRequest,
    ) -> Result<ExecOutput, TransportError> {
        self.run(target, self.os_hint.as_deref(), request)
    }

    fn exec_on(
        &self,
        node: &ManagedNode,
        request: &ExecRequest,
    ) -> Result<ExecOutput, TransportError> {
        match &node.target {
            NodeTarget::Ssh { .. } => self.run(
                &node.target,
                node.os_hint.as_deref().or(self.os_hint.as_deref()),
                request,
            ),
            target => self.exec(target, request),
        }
    }

    fn exec_script(
        &self,
        target: &NodeTarget,
        script: &str,
        timeout_secs: u64,
    ) -> Result<ExecOutput, TransportError> {
        let args = Self::script_arguments(target, script)?;
        let mut command = process::hidden_command(self.program());
        command.args(args);
        process::run(command, timeout_secs)
    }

    fn exec_peer_scope_probe(
        &self,
        target: &NodeTarget,
        script: &str,
        timeout_secs: u64,
    ) -> Result<peer_bootstrap::SshScopeReply, TransportError> {
        let args = Self::script_arguments(target, script)?;
        let trace = process::SshKeyTrace::new()?;
        let mut command = process::hidden_command(self.program());
        command
            .arg("-E")
            .arg(trace.path())
            .arg("-o")
            .arg("LogLevel=DEBUG1")
            .args(args);
        let mut output = process::run(command, timeout_secs)?;
        let host_keys = trace
            .host_keys()
            .filter(|keys| !keys.is_empty())
            .ok_or_else(|| {
                TransportError::invalid_target("Could not bind the negotiated SSH server identity")
            })?;
        output.stderr.clear();
        Ok(peer_bootstrap::SshScopeReply { output, host_keys })
    }

    fn exec_peer_with_stdin(
        &self,
        target: &NodeTarget,
        scoped: &peer_bootstrap::PeerStdinCommand,
        stdin: &[u8],
        timeout_secs: u64,
    ) -> Result<ExecOutput, TransportError> {
        if target != scoped.target() {
            return Err(TransportError::invalid_target(
                "The scoped SSH target changed",
            ));
        }
        let args = Self::script_arguments(target, scoped.script())?;
        let trace = process::SshKeyTrace::new()?;
        let mut command = process::hidden_command(self.program());
        command
            .arg("-E")
            .arg(trace.path())
            .arg("-o")
            .arg("LogLevel=DEBUG1")
            .args(args);
        process::run_after_ready(
            command,
            scoped.ready(),
            scoped.host_keys(),
            Some(process::TraceEvidence::Local(&trace)),
            stdin,
            timeout_secs,
        )
    }

    fn exec_script_with_stdin(
        &self,
        target: &NodeTarget,
        script: &str,
        stdin: &[u8],
        timeout_secs: u64,
    ) -> Result<ExecOutput, TransportError> {
        let args = Self::script_arguments(target, script)?;
        let mut command = process::hidden_command(self.program());
        command.args(args);
        process::run_with_stdin(command, stdin, timeout_secs)
    }
}

/// The `acct` program to run on the remote side.
fn remote_acct_bin(path: Option<&Path>, windows: bool) -> Result<&str, TransportError> {
    let Some(path) = path else {
        return Ok(if windows { "acct.exe" } else { "acct" });
    };
    let text = process::command_text(path.as_os_str())?;
    if text.trim().is_empty()
        || text.starts_with('-')
        || (windows && (text.contains('"') || !text.to_ascii_lowercase().ends_with(".exe")))
    {
        return Err(TransportError::invalid_target(
            "invalid acct executable path",
        ));
    }
    Ok(text)
}

const WSL_WINDOWS: &str = "wsl-windows";

fn via_wsl(os_hint: Option<&str>) -> bool {
    os_hint.is_some_and(|hint| hint.eq_ignore_ascii_case(WSL_WINDOWS))
}

fn windows_shell(os_hint: Option<&str>) -> bool {
    via_wsl(os_hint) || os_hint.is_some_and(|hint| hint.eq_ignore_ascii_case("windows"))
}

fn ssh_acct_bin<'a>(
    path: Option<&'a Path>,
    os_hint: Option<&str>,
) -> Result<&'a str, TransportError> {
    let bin = remote_acct_bin(path, windows_shell(os_hint))?;
    if path.is_some() && via_wsl(os_hint) {
        let b = bin.as_bytes();
        if b.len() < 4
            || !b[0].is_ascii_alphabetic()
            || b[1] != b':'
            || !matches!(b[2], b'/' | b'\\')
            || bin[2..].contains([':', '*', '?', '<', '>', '|'])
            || bin
                .split(['\\', '/'])
                .any(|part| matches!(part, "." | ".."))
        {
            return Err(TransportError::invalid_target(
                "Select an absolute Windows drive path to acct.exe or leave the path empty",
            ));
        }
    }
    Ok(bin)
}

/// Explicit SSH → WSL → Windows only. Without a live interop socket fail
/// before invoking any Windows executable. Never fall back to the WSL vault.
fn windows_via_wsl(command: &str) -> String {
    const BRIDGE: &str = r#"
unavailable() { printf '%s\n' 'Windows interop is unavailable in this WSL SSH session' >&2; exit 126; }
IFS= read -r kernel < /proc/sys/kernel/osrelease || unavailable
case "$kernel" in *[Mm]icrosoft*) ;; *) unavailable ;; esac
[ -n "$WSL_INTEROP" ] && [ -S "$WSL_INTEROP" ] && [ -x /usr/bin/wslpath ] || unavailable
shell=$(/usr/bin/wslpath -u 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe') || unavailable
[ -x "$shell" ] || unavailable
exec "$shell" "$@"
"#;
    // The only arguments are our fixed switches and the encoded PS program.
    let switches = command
        .strip_prefix("powershell.exe ")
        .expect("fixed PowerShell command");
    format!(
        "{} wsl-windows {switches}",
        process::posix_remote_script(BRIDGE)
    )
}

/// Build the remote command line for a POSIX shell or, when `os_hint` names Windows, for
/// OpenSSH on Windows.
pub fn remote_command(acct_bin: &str, args: &[String], os_hint: Option<&str>) -> String {
    if windows_shell(os_hint) {
        let command = windows_remote_command(acct_bin, args);
        return if via_wsl(os_hint) {
            windows_via_wsl(&command)
        } else {
            command
        };
    }
    process::posix_remote_script(&posix_acct_command(acct_bin, args))
}

fn posix_acct_command(acct_bin: &str, args: &[String]) -> String {
    let mut command = String::from(r#"PATH="$HOME/.local/bin:$PATH" exec "#);
    command.push_str(&process::shell_quote(acct_bin));
    for arg in args {
        command.push(' ');
        command.push_str(&process::shell_quote(arg));
    }
    command
}

/// Build a Windows OpenSSH remote command.
///
/// The remote shell is `cmd.exe`, so the only text it sees is a literal `powershell.exe`
/// invocation plus a base64 payload. PowerShell launches the executable directly.
pub fn windows_remote_command(acct_bin: &str, args: &[String]) -> String {
    windows_remote_launch(acct_bin, args, false)
}

fn windows_remote_launch(acct_bin: &str, args: &[String], interactive: bool) -> String {
    // Public string-only command helper retains the existing default-name
    // contract. Managed request/terminal paths use the explicit selection API.
    windows_remote_launch_selected(
        (!acct_bin.eq_ignore_ascii_case("acct.exe")).then_some(acct_bin),
        args,
        interactive,
    )
}

fn windows_remote_launch_selected(
    configured: Option<&str>,
    args: &[String],
    interactive: bool,
) -> String {
    let mut script = process::powershell_acct_launch(configured, args, interactive);
    let mode = if interactive {
        "-NoExit"
    } else {
        script.push_str("\nexit $child.ExitCode");
        "-NonInteractive"
    };
    format!(
        "powershell.exe -NoLogo -NoProfile {mode} -EncodedCommand {}",
        process::powershell_encode(&script)
    )
}

/// Map independent I/O tasks with bounded concurrency, retaining input order.
fn parallel_map<T: Sync, R: Send>(
    items: &[T],
    limit: usize,
    operation: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let workers = limit.min(items.len());
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        let mut results = Vec::with_capacity(items.len());
        for worker in 0..workers {
            let operation = &operation;
            let batch = move || {
                items
                    .iter()
                    .enumerate()
                    .skip(worker)
                    .step_by(workers)
                    .map(|(index, item)| (index, operation(item)))
                    .collect::<Vec<_>>()
            };
            match std::thread::Builder::new().spawn_scoped(scope, batch) {
                Ok(handle) => handles.push(handle),
                Err(_) => results.extend(batch()),
            }
        }
        for handle in handles {
            results.extend(
                handle
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            );
        }
        results.sort_unstable_by_key(|(index, _)| *index);
        results.into_iter().map(|(_, result)| result).collect()
    })
}

/// Route every target kind to its executor.
#[derive(Debug, Clone, Default)]
pub struct MultiTransport {
    local: LocalTransport,
    wsl: WslTransport,
    ssh: SshTransport,
}

impl MultiTransport {
    pub fn new(local: LocalTransport, wsl: WslTransport, ssh: SshTransport) -> Self {
        Self { local, wsl, ssh }
    }

    pub fn local(&self) -> &LocalTransport {
        &self.local
    }

    pub fn wsl(&self) -> &WslTransport {
        &self.wsl
    }

    pub fn ssh(&self) -> &SshTransport {
        &self.ssh
    }
}

impl Transport for MultiTransport {
    fn exec_local_with_stdin(
        &self,
        request: &ExecRequest,
        input: &[u8],
    ) -> Result<ExecOutput, TransportError> {
        self.local.exec_local_with_stdin(request, input)
    }

    fn exec(
        &self,
        target: &NodeTarget,
        request: &ExecRequest,
    ) -> Result<ExecOutput, TransportError> {
        match target {
            NodeTarget::Local => self.local.exec(target, request),
            NodeTarget::Wsl { .. } => self.wsl.exec(target, request),
            NodeTarget::Ssh { .. } => self.ssh.exec(target, request),
        }
    }

    fn exec_on(
        &self,
        node: &ManagedNode,
        request: &ExecRequest,
    ) -> Result<ExecOutput, TransportError> {
        match &node.target {
            NodeTarget::Local => self.local.exec_on(node, request),
            NodeTarget::Wsl { .. } => self.wsl.exec_on(node, request),
            NodeTarget::Ssh { .. } => self.ssh.exec_on(node, request),
        }
    }

    fn exec_script(
        &self,
        target: &NodeTarget,
        script: &str,
        timeout_secs: u64,
    ) -> Result<ExecOutput, TransportError> {
        match target {
            NodeTarget::Local => self.local.exec_script(target, script, timeout_secs),
            NodeTarget::Wsl { .. } => self.wsl.exec_script(target, script, timeout_secs),
            NodeTarget::Ssh { .. } => self.ssh.exec_script(target, script, timeout_secs),
        }
    }

    fn exec_peer_scope_probe(
        &self,
        target: &NodeTarget,
        script: &str,
        timeout_secs: u64,
    ) -> Result<peer_bootstrap::SshScopeReply, TransportError> {
        self.ssh.exec_peer_scope_probe(target, script, timeout_secs)
    }

    fn exec_peer_with_stdin(
        &self,
        target: &NodeTarget,
        command: &peer_bootstrap::PeerStdinCommand,
        stdin: &[u8],
        timeout_secs: u64,
    ) -> Result<ExecOutput, TransportError> {
        self.ssh
            .exec_peer_with_stdin(target, command, stdin, timeout_secs)
    }

    fn exec_script_with_stdin(
        &self,
        target: &NodeTarget,
        script: &str,
        stdin: &[u8],
        timeout_secs: u64,
    ) -> Result<ExecOutput, TransportError> {
        match target {
            NodeTarget::Local => {
                self.local
                    .exec_script_with_stdin(target, script, stdin, timeout_secs)
            }
            NodeTarget::Wsl { .. } => {
                self.wsl
                    .exec_script_with_stdin(target, script, stdin, timeout_secs)
            }
            NodeTarget::Ssh { .. } => {
                self.ssh
                    .exec_script_with_stdin(target, script, stdin, timeout_secs)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn ssh_target(host: &str, user: Option<&str>) -> NodeTarget {
        NodeTarget::Ssh {
            host: host.into(),
            user: user.map(str::to_owned),
        }
    }

    fn wsl_target(distribution: &str, user: Option<&str>) -> NodeTarget {
        NodeTarget::Wsl {
            distribution: distribution.into(),
            user: user.map(str::to_owned),
        }
    }

    #[test]
    fn round_trips_targets_and_nodes_through_json() {
        let target = ssh_target("office", Some("fixture"));
        let json = serde_json::to_value(&target).unwrap();
        assert_eq!(json["kind"], "ssh");
        assert_eq!(serde_json::from_value::<NodeTarget>(json).unwrap(), target);

        let local = serde_json::to_value(NodeTarget::Local).unwrap();
        assert_eq!(local, serde_json::json!({ "kind": "local" }));

        let node: ManagedNode = serde_json::from_value(serde_json::json!({
            "id": "wsl-ubuntu",
            "name": "Ubuntu",
            "target": { "kind": "wsl", "distribution": "Ubuntu" }
        }))
        .unwrap();
        assert!(node.enabled, "an omitted enabled flag means enabled");
        assert_eq!(node.acct_bin, None);
        assert_eq!(node.acct_bin_path(), None);
        assert!(!node.windows_hint());
    }

    #[test]
    fn rejects_targets_that_could_inject_options() {
        assert!(wsl_target("Ubuntu", Some("fixture")).validate().is_ok());
        assert!(ssh_target("office", None).validate().is_ok());
        assert!(wsl_target("-d", None).validate().is_err());
        assert!(wsl_target("Ubuntu", Some("-u")).validate().is_err());
        assert!(ssh_target("office name", None).validate().is_err());
        assert!(ssh_target("office", Some("a\nb")).validate().is_err());
        assert!(ssh_target("", None).validate().is_err());
    }

    #[test]
    fn builds_wsl_arguments_that_forward_arguments_verbatim() {
        let request = ExecRequest::new(["--json", "status"])
            .with_acct_bin(Some(PathBuf::from("/opt/acct")))
            .with_timeout(Some(15));
        let args = WslTransport::arguments(&wsl_target("Ubuntu", Some("fixture")), &request)
            .unwrap()
            .into_iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            args,
            [
                "-d",
                "Ubuntu",
                "-u",
                "fixture",
                "--exec",
                "/bin/sh",
                "-c",
                r#"PATH="$HOME/.local/bin:$PATH" exec "$@""#,
                "_",
                "/opt/acct",
                "--json",
                "status",
            ]
        );
        assert_eq!(request.resolved_timeout_secs(), 15);
        assert_eq!(
            ExecRequest::new(["status"]).resolved_timeout_secs(),
            DEFAULT_TIMEOUT_SECS
        );
    }

    #[test]
    fn wsl_arguments_default_to_the_acct_on_path() {
        let args =
            WslTransport::arguments(&wsl_target("Ubuntu", None), &ExecRequest::new(["doctor"]))
                .unwrap();
        let tail = args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(tail[tail.len() - 2..], ["acct", "doctor"]);
    }

    #[test]
    fn rejects_wsl_arguments_with_injected_distribution_names() {
        let request = ExecRequest::new(["status"]);
        assert!(matches!(
            WslTransport::arguments(&wsl_target("-d", None), &request),
            Err(TransportError::InvalidTarget(_))
        ));
        assert!(matches!(
            WslTransport::arguments(&NodeTarget::Local, &request),
            Err(TransportError::UnsupportedTarget)
        ));
    }

    #[test]
    fn builds_ssh_arguments_with_safe_options_and_quoted_remote_command() {
        let request = ExecRequest::new(["quota", "all", "--account", "a b;$(id)"]);
        let args = SshTransport::arguments(&ssh_target("office", Some("fixture")), None, &request)
            .unwrap()
            .into_iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        for option in [
            "-T",
            "BatchMode=yes",
            "ConnectTimeout=8",
            "StrictHostKeyChecking=yes",
            "UpdateHostKeys=no",
            "ControlMaster=no",
            "ControlPath=none",
            "ClearAllForwardings=yes",
            "PermitLocalCommand=no",
            "ServerAliveInterval=15",
            "ServerAliveCountMax=3",
        ] {
            assert!(args.iter().any(|arg| arg == option), "missing {option}");
        }
        let host_at = args.iter().position(|arg| arg == "--").unwrap();
        assert_eq!(args[host_at + 1], "office");
        assert_eq!(&args[host_at - 2..host_at], ["-l", "fixture"]);
        let remote = &args[host_at + 2];
        assert_eq!(
            remote,
            &process::posix_remote_script(
                r#"PATH="$HOME/.local/bin:$PATH" exec 'acct' 'quota' 'all' '--account' 'a b;$(id)'"#
            )
        );
        assert!(!remote.contains("a b;$(id)"));
    }

    #[test]
    fn ssh_remote_command_quotes_every_argument_and_prepends_path() {
        assert_eq!(
            posix_acct_command("acct", &["status".into()]),
            r#"PATH="$HOME/.local/bin:$PATH" exec 'acct' 'status'"#
        );
        assert_eq!(
            posix_acct_command("acct", &[]),
            r#"PATH="$HOME/.local/bin:$PATH" exec 'acct'"#
        );
        assert_eq!(
            posix_acct_command("/opt/it's/acct", &["a'b".into()]),
            r#"PATH="$HOME/.local/bin:$PATH" exec '/opt/it'"'"'s/acct' 'a'"'"'b'"#
        );
    }

    #[test]
    fn wsl_windows_arguments_use_only_absolute_windows_paths_and_encoded_commands() {
        let target = ssh_target("fixture", None);
        let mut request = ExecRequest {
            args: vec!["status".into(), "a&b|c".into()],
            ..Default::default()
        };
        for path in [
            "relative.exe",
            r"C:relative.exe",
            r"\\share\acct.exe",
            "/mnt/c/acct.exe",
            "C:/../acct.exe",
            "C:/acct.cmd",
        ] {
            request.acct_bin = Some(path.into());
            assert!(SshTransport::arguments(&target, Some("wsl-windows"), &request).is_err());
        }
        for path in [None, Some(PathBuf::from(r"C:\Test Path\acct.exe"))] {
            request.acct_bin = path;
            let args = SshTransport::arguments(&target, Some("wsl-windows"), &request).unwrap();
            let command = args.last().unwrap().to_string_lossy();
            assert!(command.starts_with("exec /bin/sh -c"));
            assert!(command
                .contains(" wsl-windows -NoLogo -NoProfile -NonInteractive -EncodedCommand "));
            assert!(!command.contains("a&b|c"));
            assert!(!command.contains("Test Path"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn wsl_windows_without_a_socket_stops_before_running_any_windows_process() {
        let mut shell = std::process::Command::new("/bin/sh");
        let command = windows_via_wsl("powershell.exe -NoLogo -NoProfile -NoExit");
        let output = shell
            .args(["-c", &command])
            .env_remove("WSL_INTEROP")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(126));
        assert!(String::from_utf8_lossy(&output.stderr).contains("Windows interop is unavailable"));
    }

    #[test]
    fn windows_ssh_distinguishes_unset_and_explicit_bare_acct() {
        use base64::Engine as _;
        let target = ssh_target("fixture", None);
        let payload = |path: Option<&Path>| {
            let request = ExecRequest::new(["status"]).with_acct_bin(path.map(Path::to_path_buf));
            let args = SshTransport::arguments(&target, Some("windows"), &request).unwrap();
            let command = args.last().unwrap().to_str().unwrap();
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(command.rsplit(' ').next().unwrap())
                .unwrap();
            let (units, remainder) = bytes.as_chunks::<2>();
            assert!(remainder.is_empty());
            String::from_utf16(
                &units
                    .iter()
                    .copied()
                    .map(u16::from_le_bytes)
                    .collect::<Vec<_>>(),
            )
            .unwrap()
        };
        let auto = payload(None);
        let explicit = payload(Some(Path::new("acct.exe")));
        assert!(auto.contains("$acctBin = $null"));
        assert!(explicit.contains("$acctBin = 'acct.exe'"));
        assert!(auto.contains(discovery::WINDOWS_RESOLVE));
        assert!(explicit.contains(discovery::WINDOWS_RESOLVE));
    }

    #[test]
    fn windows_ssh_commands_hide_arguments_inside_an_encoded_payload() {
        let command = remote_command(
            r"C:\Program Files\acct\acct.exe",
            &["accounts".into(), "login".into(), "a&b|c".into()],
            Some("Windows"),
        );
        assert!(command
            .starts_with("powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand "));
        let payload = command.rsplit(' ').next().unwrap();
        assert!(
            payload
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=')),
            "the remote cmd.exe only sees base64"
        );
        assert!(!command.contains("a&b|c"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_remote_command_preserves_real_argv_and_exit_code() {
        use std::os::windows::process::CommandExt;

        let temp = tempfile::tempdir().unwrap();
        let fixture = temp.path().join("argv ‘quoted’ fixture.ps1");
        fs::write(&fixture, r#"
            [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
            $argv = [Environment]::GetCommandLineArgs()
            [Console]::OpenStandardError().Write([byte[]]::new(65536), 0, 65536)
            [Console]::OpenStandardError().Write([byte[]](0,255,128,1), 0, 4)
            [Console]::WriteLine((ConvertTo-Json -InputObject @($argv[4..($argv.Length - 1)]) -Compress))
            exit 5
        "#).unwrap();
        let expected = [
            "",
            "two words",
            r#"a"b"#,
            r"trailing \",
            "a'b‘c’d",
            "value%PATH%!;$()`^&|",
            "-o",
        ];
        let mut args = vec![
            "-NoProfile".into(),
            "-File".into(),
            fixture.to_str().unwrap().into(),
        ];
        args.extend(expected.map(str::to_owned));
        let program = process::powershell_program();
        let encoded = windows_remote_command(program.to_str().unwrap(), &args);
        let mut cmd = process::hidden_command(process::system_program("cmd.exe", "cmd.exe"));
        cmd.args(["/d", "/v:off", "/c"]).raw_arg(encoded);
        let output = process::run(cmd, 20).unwrap();
        assert_eq!(output.exit_code, Some(5), "{}", output.stderr_text());
        assert_eq!(
            serde_json::from_slice::<Vec<String>>(&output.stdout).unwrap(),
            expected
        );
        let marker = [0, 255, 128, 1];
        assert!(output.stderr.len() >= 65_540);
        assert!(output.stderr.windows(4).any(|bytes| bytes == marker));
    }

    #[test]
    fn rejects_ssh_arguments_with_injected_hosts_or_users() {
        let request = ExecRequest::new(["status"]);
        assert!(matches!(
            SshTransport::arguments(&ssh_target("-oProxyCommand=evil", None), None, &request),
            Err(TransportError::InvalidTarget(_))
        ));
        assert!(matches!(
            SshTransport::arguments(&ssh_target("office", Some("-l root")), None, &request),
            Err(TransportError::InvalidTarget(_))
        ));
        assert!(matches!(
            SshTransport::arguments(&wsl_target("Ubuntu", None), None, &request),
            Err(TransportError::UnsupportedTarget)
        ));
    }

    #[test]
    fn redacts_error_text_from_external_output() {
        let error = TransportError::protocol(
            "acct failed with access_token=fixture",
            "Authorization: Bearer fixture-token",
        );
        let message = error.to_string();
        assert!(message.contains("[hidden]"));
        assert!(!message.contains("fixture"));
        match error {
            TransportError::Protocol { stderr, .. } => {
                assert_eq!(stderr, "Authorization: Bearer [hidden]");
            }
            other => panic!("unexpected variant: {other:?}"),
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_installed_acct_prefers_standalone_then_new_desktop_and_never_old_flat() {
        let temp = tempfile::tempdir().unwrap();
        let standalone = temp.path().join(r"AccountSwitcher\bin\acct.exe");
        let desktop = temp.path().join(r"Programs\LoginFerry\app\acct.exe");
        let legacy = temp.path().join(r"AccountSwitcher\acct.exe");
        for file in [&standalone, &desktop, &legacy] {
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, b"fixture only").unwrap();
        }
        assert_eq!(
            installed_windows_acct(temp.path()).as_deref(),
            Some(standalone.as_path())
        );
        let configured = LocalTransport::new(Some(desktop.clone()));
        assert_eq!(configured.resolve(None).unwrap(), desktop);
        assert_eq!(configured.resolve(Some(&standalone)).unwrap(), standalone);
        fs::remove_file(&standalone).unwrap();
        assert_eq!(
            installed_windows_acct(temp.path()).as_deref(),
            Some(desktop.as_path())
        );
        assert!(LocalTransport::new(Some(standalone)).resolve(None).is_err());
        fs::remove_file(&desktop).unwrap();
        assert!(installed_windows_acct(temp.path()).is_none());
        assert!(configured.resolve(None).is_err());
    }

    #[test]
    fn local_transport_prefers_an_explicit_executable() {
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join(acct_program_name());
        #[cfg(unix)]
        let request = {
            use std::os::unix::fs::PermissionsExt;
            fs::write(&binary, "#!/bin/sh\nprintf 'ok\\n'\n").unwrap();
            fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
            ExecRequest::new(["status"])
        };
        #[cfg(windows)]
        let request = {
            fs::copy(process::system_program("cmd.exe", "cmd.exe"), &binary).unwrap();
            ExecRequest::new(["/d", "/c", "echo ok"])
        };
        let transport = LocalTransport::default();
        assert_eq!(
            transport.resolve(Some(&binary)).unwrap(),
            std::path::absolute(&binary).unwrap()
        );
        let output = transport
            .exec(
                &NodeTarget::Local,
                &request.with_acct_bin(Some(binary.clone())),
            )
            .unwrap();
        assert_eq!(output.exit_code, Some(0));
        assert!(output.stdout_text().contains("ok"));

        let configured = LocalTransport::new(Some(binary));
        assert!(configured.resolve(None).is_ok());
        assert!(matches!(
            transport.exec(&wsl_target("Ubuntu", None), &ExecRequest::new(["status"])),
            Err(TransportError::UnsupportedTarget)
        ));
    }

    #[test]
    fn a_configured_acct_path_never_falls_back_to_path() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("not-there").join(acct_program_name());
        let configured = LocalTransport::new(Some(missing.clone()));
        match configured.resolve(None) {
            Err(TransportError::InvalidTarget(message)) => {
                assert!(message.contains("configured acct executable"), "{message}");
            }
            other => panic!("a missing configured binary must fail: {other:?}"),
        }
        assert!(matches!(
            configured.exec(
                &NodeTarget::Local,
                &ExecRequest::new(["status"]).with_acct_bin(Some(missing.clone())),
            ),
            Err(TransportError::InvalidTarget(_))
        ));
        // An empty configured value means "unset" and keeps the default lookup order.
        match LocalTransport::new(Some(PathBuf::new())).resolve(None) {
            Ok(_) => {}
            Err(TransportError::InvalidTarget(message)) => {
                assert!(!message.contains("configured acct executable"), "{message}");
            }
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn rejects_remote_control_characters_and_invalid_executables() {
        let ssh = ssh_target("office", None);
        let wsl = wsl_target("Debian", None);
        for arg in ["embedded\0nul", "one\ntwo", "tab\targ", "del\u{7f}"] {
            let request = ExecRequest::new([arg]);
            assert!(WslTransport::arguments(&wsl, &request).is_err());
            assert!(SshTransport::arguments(&ssh, None, &request).is_err());
            assert!(SshTransport::arguments(&ssh, Some("windows"), &request).is_err());
        }
        for bin in ["-exec", "C:\\acct.cmd", "C:\\broken\" acct.exe"] {
            let request = ExecRequest::default().with_acct_bin(Some(bin.into()));
            assert!(SshTransport::arguments(&ssh, Some("windows"), &request).is_err());
        }
        for token in [
            "-o",
            "office@another",
            "host;id",
            "host%name",
            "host$(id)",
            "ssh://host",
            "a\\b",
            "a\"b",
        ] {
            assert!(ssh_target(token, None).validate().is_err());
            assert!(ssh_target("host", Some(token)).validate().is_err());
            assert!(wsl_target(token, None).validate().is_err());
        }
        assert!(ssh_target("2001:db8::1", None).validate().is_ok());
    }

    #[test]
    fn discovery_transport_uses_the_openssh_config_and_wsl_login_shell() {
        let ssh = SshTransport::script_arguments(&ssh_target("office", None), "fixed").unwrap();
        assert!(
            !ssh.iter().any(|arg| arg == "-F"),
            "discovery must honour ~/.ssh/config so aliases resolve to the managed endpoint"
        );
        assert_eq!(ssh[..SSH_SAFE_OPTIONS.len()], *SSH_SAFE_OPTIONS);
        let host_at = ssh.iter().position(|arg| arg == "--").unwrap();
        assert_eq!(ssh[host_at + 1], "office");
        assert_eq!(ssh[host_at + 2], "fixed");
        let wsl = WslTransport::script_arguments(&wsl_target("Debian", None), "fixed").unwrap();
        assert_eq!(&wsl[2..], ["--exec", "/bin/sh", "-c", "fixed"]);
    }

    #[test]
    fn multi_transport_routes_each_target_kind() {
        let transport = MultiTransport::new(
            LocalTransport::default(),
            WslTransport::with_program("acct-transport-missing-wsl"),
            SshTransport::with_program("acct-transport-missing-ssh"),
        );
        assert!(matches!(
            transport.exec_script(&NodeTarget::Local, "true", 1),
            Err(TransportError::UnsupportedTarget)
        ));
        // An invalid target is rejected before any program is started.
        assert!(matches!(
            transport.exec(&wsl_target("-bad", None), &ExecRequest::new(["status"])),
            Err(TransportError::InvalidTarget(_))
        ));
        // Each kind reaches its own executor, and each reports the missing program as IO.
        assert!(matches!(
            transport.exec(&wsl_target("Ubuntu", None), &ExecRequest::new(["status"])),
            Err(TransportError::Io(_))
        ));
        assert!(matches!(
            transport.exec(&ssh_target("office", None), &ExecRequest::new(["status"])),
            Err(TransportError::Io(_))
        ));
    }
}
