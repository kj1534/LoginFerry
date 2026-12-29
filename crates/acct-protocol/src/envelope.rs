use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitCode {
    Success = 0,
    GeneralError = 1,
    ConfigOrArgError = 2,
    PreflightBlocked = 3,
    CredentialInvalid = 4,
    PartialFailure = 5,
}

pub mod error_codes {
    pub const PREFLIGHT_BLOCKED: &str = "PREFLIGHT_BLOCKED";
    pub const RECOVERY_REQUIRED: &str = "RECOVERY_REQUIRED";
    pub const CREDENTIAL_INVALID: &str = "CREDENTIAL_INVALID";
    pub const INVALID_ARGS: &str = "INVALID_ARGS";
    pub const INVALID_CONFIG: &str = "INVALID_CONFIG";
    pub const NOT_IMPLEMENTED: &str = "NOT_IMPLEMENTED";
    pub const LOGIN_NO_CREDENTIAL: &str = "LOGIN_NO_CREDENTIAL";
    pub const LOGIN_SAVE_FAILED: &str = "LOGIN_SAVE_FAILED";
    pub const LOGIN_PROVIDER_EXIT: &str = "LOGIN_PROVIDER_EXIT";
    pub const LOGIN_PROVIDER_START_FAILED: &str = "LOGIN_PROVIDER_START_FAILED";
    pub const AGY_CREDENTIAL_SESSION_UNAVAILABLE: &str = "AGY_CREDENTIAL_SESSION_UNAVAILABLE";
    pub const IO_ERROR: &str = "IO_ERROR";
    pub const COMMAND_FAILED: &str = "COMMAND_FAILED";
    pub const INTERNAL_ERROR: &str = "INTERNAL_ERROR";
    pub const PARTIAL_FAILURE: &str = "PARTIAL_FAILURE";
    pub const QUOTA_FORBIDDEN: &str = "QUOTA_FORBIDDEN";
    pub const QUOTA_RATE_LIMITED: &str = "QUOTA_RATE_LIMITED";
    pub const QUOTA_TIMEOUT: &str = "QUOTA_TIMEOUT";
    pub const QUOTA_NETWORK: &str = "QUOTA_NETWORK";
    pub const QUOTA_RESPONSE: &str = "QUOTA_RESPONSE";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInfo {
    pub hostname: String,
    pub os: String,
    pub arch: String,
    /// Optional execution-context continuity evidence. It is not a network
    /// authentication mechanism or a persistent device identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<HostEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostEvidence {
    pub acct_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_context: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostRelation {
    Confirmed,
    Weak,
    Changed,
}

impl HostInfo {
    /// Compare reports for continuity within an already trusted transport. A
    /// report with only legacy labels, or matching incomplete evidence, is
    /// weak even when those values agree. Any evidence transition invalidates
    /// an earlier scope; it cannot silently promote an old observation.
    pub fn relation(&self, other: &Self) -> HostRelation {
        if self.hostname != other.hostname
            || self.os != other.os
            || self.arch != other.arch
            || self.evidence != other.evidence
        {
            return HostRelation::Changed;
        }
        let context = |value: Option<&str>| {
            value.is_some_and(|digest| {
                digest.len() == 64
                    && digest
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        };
        if self.evidence.as_ref().is_some_and(|evidence| {
            !evidence.acct_version.trim().is_empty()
                && context(evidence.instance_context.as_deref())
                && context(evidence.principal_context.as_deref())
        }) {
            HostRelation::Confirmed
        } else {
            HostRelation::Weak
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorInfo {
    pub code: String,
    pub message: String,
    pub details: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope<T> {
    pub schema_version: u32,
    pub ok: bool,
    pub command: String,
    pub host: HostInfo,
    pub generated_at: String,
    pub data: Option<T>,
    pub warnings: Vec<String>,
    pub error: Option<ErrorInfo>,
}

impl<T> Envelope<T> {
    pub fn success(
        command: impl Into<String>,
        host: HostInfo,
        generated_at: impl Into<String>,
        data: T,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            ok: true,
            command: command.into(),
            host,
            generated_at: generated_at.into(),
            data: Some(data),
            warnings: Vec::new(),
            error: None,
        }
    }

    pub fn failure(
        command: impl Into<String>,
        host: HostInfo,
        generated_at: impl Into<String>,
        error: ErrorInfo,
        data: Option<T>,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            ok: false,
            command: command.into(),
            host,
            generated_at: generated_at.into(),
            data,
            warnings: Vec::new(),
            error: Some(error),
        }
    }
}
