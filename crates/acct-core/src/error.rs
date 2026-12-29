use acct_protocol::{error_codes as codes, ErrorInfo, ExitCode};
use serde_json::Value;
use thiserror::Error;

use crate::redact::redact_text;

fn safe(message: &str) -> String {
    redact_text(message, &[])
}

#[derive(Error)]
pub enum CoreError {
    #[error("{}", safe(message))]
    PreflightBlocked {
        message: String,
        details: Option<Value>,
    },
    #[error("{}", safe(.0))]
    RecoveryRequired(String),
    #[error("{}", safe(.0))]
    CredentialInvalid(String),
    #[error("{}", safe(.0))]
    InvalidArgs(String),
    #[error("{}", safe(.0))]
    InvalidConfig(String),
    #[error("{}", safe(.0))]
    NotImplemented(String),
    #[error("{}", safe(&.0.to_string()))]
    Io(#[from] std::io::Error),
    #[error("{}", safe(.0))]
    CommandFailed(String),
    /// OS/resolver positively confirmed that the target never executed.
    #[error("{}", safe(.0))]
    ProviderNotStarted(String),
    #[error("Could not start the native sign-in process")]
    LoginProviderStartFailed,
    #[error("The sign-in process exited before confirming completed authentication")]
    LoginProviderExit,
    #[error("Sign-in returned without a new credential in the selected account directory")]
    LoginNoCredential,
    #[error("Could not save the new credential. {}", safe(.0))]
    LoginSaveFailed(String),
    #[error("Windows logon session cannot access AGY Credential Manager (os error 1312). Use an interactive desktop session or configured file-only mode.")]
    AgyCredentialSessionUnavailable,
    #[error("Google identity does not match the expected AGY account")]
    AgyIdentityMismatch,
    #[error("{}", safe(.0))]
    Internal(String),
}

impl std::fmt::Debug for CoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error_info().fmt(f)
    }
}

impl CoreError {
    pub fn blocked(message: impl Into<String>) -> Self {
        Self::PreflightBlocked {
            message: message.into(),
            details: None,
        }
    }

    pub(crate) fn login_save(self) -> Self {
        match self {
            Self::Io(_) | Self::Internal(_) => Self::LoginSaveFailed(self.to_string()),
            _ => self,
        }
    }

    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::PreflightBlocked { .. }
            | Self::RecoveryRequired(_)
            | Self::ProviderNotStarted(_) => ExitCode::PreflightBlocked,
            Self::CredentialInvalid(_) | Self::LoginNoCredential => ExitCode::CredentialInvalid,
            Self::InvalidArgs(_) | Self::InvalidConfig(_) => ExitCode::ConfigOrArgError,
            _ => ExitCode::GeneralError,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::PreflightBlocked { .. } | Self::ProviderNotStarted(_) => codes::PREFLIGHT_BLOCKED,
            Self::RecoveryRequired(_) => codes::RECOVERY_REQUIRED,
            Self::CredentialInvalid(_) => codes::CREDENTIAL_INVALID,
            Self::InvalidArgs(_) => codes::INVALID_ARGS,
            Self::InvalidConfig(_) => codes::INVALID_CONFIG,
            Self::NotImplemented(_) => codes::NOT_IMPLEMENTED,
            Self::LoginProviderStartFailed => codes::LOGIN_PROVIDER_START_FAILED,
            Self::AgyCredentialSessionUnavailable => codes::AGY_CREDENTIAL_SESSION_UNAVAILABLE,
            Self::LoginProviderExit => codes::LOGIN_PROVIDER_EXIT,
            Self::LoginNoCredential => codes::LOGIN_NO_CREDENTIAL,
            Self::LoginSaveFailed(_) => codes::LOGIN_SAVE_FAILED,
            Self::Io(_) => codes::IO_ERROR,
            Self::CommandFailed(_) | Self::AgyIdentityMismatch => codes::COMMAND_FAILED,
            Self::Internal(_) => codes::INTERNAL_ERROR,
        }
    }

    pub fn error_info(&self) -> ErrorInfo {
        let details = match self {
            Self::ProviderNotStarted(_) => Some(serde_json::json!({"provider_not_started": true})),
            Self::PreflightBlocked { details, .. } => {
                details.clone().map(crate::redact::redact_value)
            }
            _ => None,
        };
        ErrorInfo {
            code: self.code().into(),
            message: self.to_string(),
            details,
        }
    }
}
