//! 测试替身：可编程的 `Transport`，让 IPC 编排层在没有真实设备、没有 `acct`、
//! 也不链接 `acct-core` 的情况下被测到。

use std::sync::Mutex;

use acct_transport::{ExecOutput, ExecRequest, NodeTarget, Transport, TransportError};

type Handler =
    Box<dyn Fn(&NodeTarget, &ExecRequest) -> Result<ExecOutput, TransportError> + Send + Sync>;

/// 记录每次调用并回放固定结果的 transport。
pub struct MockTransport {
    handler: Handler,
    calls: Mutex<Vec<(NodeTarget, ExecRequest)>>,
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
            calls: Mutex::new(Vec::new()),
        }
    }

    /// 所有请求都返回同一份 stdout/stderr/退出码。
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

    pub fn calls(&self) -> Vec<(NodeTarget, ExecRequest)> {
        self.calls
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    /// 每次调用的参数向量，按调用顺序。
    pub fn arguments(&self) -> Vec<Vec<String>> {
        self.calls()
            .into_iter()
            .map(|(_, request)| {
                request
                    .args
                    .iter()
                    .map(|arg| arg.to_string_lossy().into_owned())
                    .collect()
            })
            .collect()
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
}

/// 指定退出码与 stdout 的应答。
pub fn output(exit_code: i32, stdout: &str) -> ExecOutput {
    ExecOutput {
        exit_code: Some(exit_code),
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
    }
}
