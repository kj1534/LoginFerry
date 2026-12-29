//! Test doubles shared by the module unit tests.

use std::sync::Mutex;

use crate::{ExecOutput, ExecRequest, NodeTarget, Transport, TransportError};

type Handler =
    Box<dyn Fn(&NodeTarget, &ExecRequest) -> Result<ExecOutput, TransportError> + Send + Sync>;
type ScriptHandler =
    Box<dyn Fn(&NodeTarget, &str) -> Result<ExecOutput, TransportError> + Send + Sync>;
type StdinScriptHandler =
    Box<dyn Fn(&NodeTarget, &str, &[u8]) -> Result<ExecOutput, TransportError> + Send + Sync>;

/// A transport that answers from closures and records every request it saw.
pub struct MockTransport {
    handler: Handler,
    script_handler: Option<ScriptHandler>,
    stdin_script_handler: Option<StdinScriptHandler>,
    calls: Mutex<Vec<(NodeTarget, ExecRequest)>>,
    scripts: Mutex<Vec<(NodeTarget, String)>>,
    stdin_scripts: Mutex<Vec<(NodeTarget, String, Vec<u8>)>>,
    peer_staged_calls: Mutex<usize>,
}

impl MockTransport {
    pub fn new(
        handler: impl Fn(&NodeTarget, &ExecRequest) -> Result<ExecOutput, TransportError>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        Self {
            handler: Box::new(handler),
            script_handler: None,
            stdin_script_handler: None,
            calls: Mutex::new(Vec::new()),
            scripts: Mutex::new(Vec::new()),
            stdin_scripts: Mutex::new(Vec::new()),
            peer_staged_calls: Mutex::new(0),
        }
    }

    /// Answer every request with the same stdout/stderr/exit code.
    pub fn static_output(exit_code: i32, stdout: &str, stderr: &str) -> Self {
        let stdout = stdout.as_bytes().to_vec();
        let stderr = stderr.as_bytes().to_vec();
        Self::new(move |_, _| {
            Ok(ExecOutput {
                exit_code: Some(exit_code),
                stdout: stdout.clone(),
                stderr: stderr.clone(),
            })
        })
    }

    /// Answer read-only probe scripts; without a handler they are unsupported.
    pub fn with_script_handler(
        mut self,
        handler: impl Fn(&NodeTarget, &str) -> Result<ExecOutput, TransportError>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        self.script_handler = Some(Box::new(handler));
        self
    }

    /// Answer scripts that consume stdin, such as the release install script.
    pub fn with_stdin_script_handler(
        mut self,
        handler: impl Fn(&NodeTarget, &str, &[u8]) -> Result<ExecOutput, TransportError>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        self.stdin_script_handler = Some(Box::new(handler));
        self
    }

    pub fn calls(&self) -> Vec<(NodeTarget, ExecRequest)> {
        self.calls
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn requests(&self) -> Vec<(NodeTarget, ExecRequest)> {
        self.calls()
    }

    pub fn scripts(&self) -> Vec<(NodeTarget, String)> {
        self.scripts
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn peer_staged_calls(&self) -> usize {
        *self
            .peer_staged_calls
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    /// Scripts that were fed stdin, with the exact bytes they received.
    pub fn stdin_scripts(&self) -> Vec<(NodeTarget, String, Vec<u8>)> {
        self.stdin_scripts
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }
}

impl Transport for MockTransport {
    fn exec(
        &self,
        target: &NodeTarget,
        request: &ExecRequest,
    ) -> Result<ExecOutput, TransportError> {
        self.calls
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push((target.clone(), request.clone()));
        (self.handler)(target, request)
    }

    fn exec_script(
        &self,
        target: &NodeTarget,
        script: &str,
        _timeout_secs: u64,
    ) -> Result<ExecOutput, TransportError> {
        self.scripts
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push((target.clone(), script.to_owned()));
        match &self.script_handler {
            Some(handler) => handler(target, script),
            None => Err(TransportError::UnsupportedTarget),
        }
    }

    fn exec_peer_scope_probe(
        &self,
        target: &NodeTarget,
        script: &str,
        timeout_secs: u64,
    ) -> Result<crate::peer_bootstrap::SshScopeReply, TransportError> {
        Ok(crate::peer_bootstrap::SshScopeReply {
            output: self.exec_script(target, script, timeout_secs)?,
            host_keys: vec![
                "ssh-ed25519 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            ],
        })
    }

    fn exec_peer_with_stdin(
        &self,
        target: &NodeTarget,
        command: &crate::peer_bootstrap::PeerStdinCommand,
        stdin: &[u8],
        timeout_secs: u64,
    ) -> Result<ExecOutput, TransportError> {
        *self
            .peer_staged_calls
            .lock()
            .unwrap_or_else(|error| error.into_inner()) += 1;
        self.exec_script_with_stdin(target, command.script(), stdin, timeout_secs)
    }

    fn exec_script_with_stdin(
        &self,
        target: &NodeTarget,
        script: &str,
        stdin: &[u8],
        _timeout_secs: u64,
    ) -> Result<ExecOutput, TransportError> {
        self.stdin_scripts
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push((target.clone(), script.to_owned(), stdin.to_vec()));
        match &self.stdin_script_handler {
            Some(handler) => handler(target, script, stdin),
            None => Err(TransportError::UnsupportedTarget),
        }
    }
}

/// A zero-exit response with the given stdout.
pub fn output(exit_code: i32, stdout: &str) -> ExecOutput {
    ExecOutput {
        exit_code: Some(exit_code),
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
    }
}

/// Argument vector of a recorded request, as lossy strings.
pub fn request_args(request: &ExecRequest) -> Vec<String> {
    request
        .args
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect()
}
