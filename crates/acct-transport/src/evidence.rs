//! Safe per-call receipt evidence. The source of a display row is not a claim
//! that the response came from a different, newly authenticated host.
use std::ffi::OsString;

use acct_protocol::{Envelope, ErrorInfo, ExitCode, HostInfo};
use chrono::{SecondsFormat, Utc};
use serde::Serialize;

use crate::{redact, TransportError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallCertainty {
    NotRequested,
    NotDispatched,
    ConfirmedSuccess,
    ConfirmedFailure,
    Partial,
    Uncertain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallStage {
    NotRequested,
    Route,
    Dispatch,
    Response,
    Decode,
    Boundary,
    Aggregate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallSource {
    Actual,
    Derived,
}

/// No argv, stdout, stderr or credential material belongs in this record.
/// A response's host is its reported context, not network authentication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CallEvidence {
    pub source: CallSource,
    pub certainty: CallCertainty,
    pub stage: CallStage,
    pub command: Option<String>,
    pub host: Option<HostInfo>,
    pub generated_at: Option<String>,
    pub received_at: Option<String>,
    pub exit_code: Option<i32>,
    pub error: Option<ErrorInfo>,
    pub warnings: Vec<String>,
}

pub(crate) fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Time metadata is not a free text field. Keep the original wire precision
/// only if the entire bounded ASCII value is an actual RFC3339 timestamp.
pub(crate) fn valid_timestamp(value: &str) -> bool {
    value.len() <= 64
        && value.bytes().all(|byte| {
            byte.is_ascii_digit()
                || matches!(byte, b'T' | b't' | b'Z' | b'z' | b'-' | b'+' | b':' | b'.')
        })
        && chrono::DateTime::parse_from_rfc3339(value).is_ok()
}

// Only fixed CLI vocabulary may appear in a command label, never arguments.
const COMMANDS: &[&str] = &[
    "status",
    "status independent overview",
    "doctor",
    "quota",
    "quota all",
    "quota codex",
    "quota agy",
    "quota magpie",
    "accounts",
    "accounts list",
    "accounts list codex",
    "accounts list agy",
    "accounts list codex disk-only",
    "accounts list agy disk-only",
    "device inspect",
    "recovery inspect codex",
    "recovery inspect agy",
    "recovery apply codex",
    "recovery apply agy",
    "accounts login",
    "accounts save",
    "accounts remove",
    "accounts rename",
    "accounts verify",
    "accounts login-receipt",
    "accounts project-note",
    "accounts auto-save",
    "warmup",
    "schedule",
    "schedule warmup",
    "switch",
    "switch-intent",
    "switch-intent codex prepare",
    "switch-intent codex commit",
    "switch-intent codex inspect",
    "switch-intent agy prepare",
    "switch-intent agy commit",
    "switch-intent agy inspect",
    "recover",
    "jobs",
    "jobs resume-lease-inspect",
    "jobs resume-lease-release",
    "backup",
    "settings",
    "service",
    "resume",
    "run",
    "maintenance",
    "agy",
];

pub(crate) fn command_label(args: &[OsString]) -> Option<String> {
    let first = args.first()?.to_str()?;
    let second = args.get(1).and_then(|arg| arg.to_str());
    let third = args.get(2).and_then(|arg| arg.to_str());
    if first == "status"
        && second == Some("--overview")
        && third == Some("--independent-providers")
        && args.len() == 3
    {
        return Some("status independent overview".into());
    }
    if let (Some(second), Some(third)) = (second, third) {
        if first == "accounts"
            && second == "list"
            && matches!(third, "codex" | "agy")
            && args.get(3).and_then(|arg| arg.to_str()) == Some("--disk-only")
            && args.len() == 4
        {
            return Some(format!("accounts list {third} disk-only"));
        }
        if first == "recovery"
            && matches!(third, "codex" | "agy")
            && ((second == "inspect" && args.len() == 3) || (second == "apply" && args.len() == 4))
        {
            return Some(format!("recovery {second} {third}"));
        }
        if first == "accounts" && second == "list" && matches!(third, "codex" | "agy") {
            return Some(format!("accounts list {third}"));
        }
        if first == "switch-intent"
            && matches!(second, "codex" | "agy")
            && matches!(third, "prepare" | "commit" | "inspect")
        {
            return Some(format!("switch-intent {second} {third}"));
        }
    }
    if let Some(second) = second {
        let label = format!("{first} {second}");
        if COMMANDS.contains(&label.as_str()) {
            return Some(label);
        }
    }
    safe_command(Some(first))
}

fn safe_command(label: Option<&str>) -> Option<String> {
    label
        .filter(|value| COMMANDS.contains(value))
        .map(str::to_owned)
}

pub(crate) fn safe_error(mut error: ErrorInfo) -> ErrorInfo {
    error.code = redact::redact_text(&error.code, &[]);
    error.message = redact::redact_text(&error.message, &[]);
    if let Some(details) = &mut error.details {
        redact::redact_json(details);
    }
    error
}

pub(crate) fn fixed_error(code: &str, message: &str) -> ErrorInfo {
    ErrorInfo {
        code: code.into(),
        message: message.into(),
        details: None,
    }
}

/// Classify the fixed SSH trust diagnostics before textual redaction. Never
/// include the original line or infer that the remote action did not run.
pub(crate) fn ssh_boundary_error(
    exit_code: Option<i32>,
    stderr: &str,
) -> Option<(&'static str, &'static str)> {
    if exit_code != Some(255) {
        return None;
    }
    let stderr = stderr.to_ascii_lowercase();
    if stderr.contains("host key verification failed")
        || stderr.contains("remote host identification has changed")
        || stderr.contains("host key is known")
    {
        Some((
            "SSH_HOST_KEY_UNVERIFIED",
            "SSH server identity could not be verified",
        ))
    } else if stderr.contains("permission denied") || stderr.contains("authentication failed") {
        Some((
            "SSH_AUTH_UNVERIFIED",
            "SSH authentication could not be confirmed",
        ))
    } else {
        None
    }
}

impl CallEvidence {
    pub fn derived(
        certainty: CallCertainty,
        stage: CallStage,
        command: Option<&str>,
        error: Option<ErrorInfo>,
    ) -> Self {
        Self {
            source: CallSource::Derived,
            certainty,
            stage,
            command: safe_command(command),
            host: None,
            generated_at: None,
            received_at: None,
            exit_code: None,
            error: error.map(safe_error),
            warnings: Vec::new(),
        }
    }

    pub(crate) fn response<T>(
        command: Option<String>,
        envelope: &Envelope<T>,
        exit_code: Option<i32>,
        received_at: String,
    ) -> Self {
        let certainty = match exit_code {
            Some(code) if code == ExitCode::Success as i32 => CallCertainty::ConfirmedSuccess,
            Some(code) if code == ExitCode::PartialFailure as i32 => CallCertainty::Partial,
            _ => CallCertainty::ConfirmedFailure,
        };
        Self {
            source: CallSource::Actual,
            certainty,
            stage: CallStage::Response,
            command,
            host: Some(envelope.host.clone()),
            generated_at: valid_timestamp(&envelope.generated_at)
                .then(|| envelope.generated_at.clone()),
            received_at: valid_timestamp(&received_at).then_some(received_at),
            exit_code,
            error: envelope.error.clone(),
            warnings: envelope.warnings.clone(),
        }
    }

    pub(crate) fn failed_attempt(
        command: Option<String>,
        error: &TransportError,
        before_dispatch: bool,
    ) -> Self {
        let (code, message) = match error.root_cause() {
            TransportError::Timeout(_) => {
                ("TRANSPORT_TIMEOUT", "No confirmed response before timeout")
            }
            TransportError::UnsupportedTarget | TransportError::InvalidTarget(_) => (
                "TRANSPORT_ROUTE_UNAVAILABLE",
                "The selected transport or command target was unavailable",
            ),
            TransportError::Protocol { .. } => (
                "TRANSPORT_RESPONSE_UNVERIFIED",
                "The command response could not be verified",
            ),
            TransportError::CommandFailed {
                exit_code, stderr, ..
            } => ssh_boundary_error(*exit_code, stderr)
                .unwrap_or(("TRANSPORT_UNCONFIRMED", "No confirmed command response")),
            _ => ("TRANSPORT_UNCONFIRMED", "No confirmed command response"),
        };
        let mut evidence = Self::derived(
            if before_dispatch {
                CallCertainty::NotDispatched
            } else {
                CallCertainty::Uncertain
            },
            if before_dispatch {
                CallStage::Route
            } else {
                CallStage::Dispatch
            },
            command.as_deref(),
            Some(fixed_error(code, message)),
        );
        if !before_dispatch {
            evidence.source = CallSource::Actual;
        }
        if let TransportError::CommandFailed { exit_code, .. } = error.root_cause() {
            evidence.exit_code = *exit_code;
            evidence.received_at = Some(now());
        }
        evidence
    }

    pub(crate) fn invalid_response(
        command: Option<String>,
        exit_code: Option<i32>,
        received_at: String,
        envelope: Option<&Envelope<serde_json::Value>>,
    ) -> Self {
        let mut evidence = if let Some(envelope) = envelope {
            Self::response(command, envelope, exit_code, received_at)
        } else {
            Self {
                source: CallSource::Actual,
                certainty: CallCertainty::Uncertain,
                stage: CallStage::Decode,
                command,
                host: None,
                generated_at: None,
                received_at: Some(received_at),
                exit_code,
                error: None,
                warnings: Vec::new(),
            }
        };
        evidence.stage = CallStage::Decode;
        evidence.certainty = CallCertainty::Uncertain;
        if evidence.error.is_none() {
            evidence.error = Some(fixed_error(
                "TRANSPORT_RESPONSE_UNVERIFIED",
                "The command response could not be verified",
            ));
        }
        evidence
    }
}
