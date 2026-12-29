//! LoginFerry's read-only Host/Agent control plane.
//! No account credentials, execution capabilities, arbitrary paths or commands
//! are accepted by this module. Enrollment is explicit and uses pinned TLS,
//! one-time invitations and a per-agent TLS private key.
mod agent;
mod discovery;
mod enrollment;
mod host;
mod store;
mod tls;
mod wire;

pub use agent::{Agent, AgentBinding};
pub use discovery::{discover, DiscoveredHost};
pub use enrollment::{
    AbandonmentClaims, AbandonmentDisposition, AbandonmentReceipt, AgentEnrollmentInspection,
    HeartbeatCheckpoint, HostBinding, HostEnrollmentInspection, HostEnrollmentState,
    PeerIdentityRotationReceipt, PendingEnrollment, PublicEnrollmentReceipt, PublicReceiptState,
    ScopedAgentEnrollmentInspection, MAX_ABANDONMENT_SECONDS,
};
pub use host::{Host, DEFAULT_PORT};
pub use store::{
    check_private_trace_dir, check_private_trace_file, create_private_trace_dir, PrivateTraceDir,
};
pub use wire::{
    display_label_safe, AgentSnapshot, DisplayPrivacySummary, HeartbeatReceipt, HostOverview,
    Invitation, JoinReceipt, PeerAccount, PeerActivity, PeerActivityState, PeerDevice,
    PeerErrorCode, PeerHarness, PeerProvider, PeerScope, ProviderError, FRESH_SECONDS,
    HIDDEN_ALIAS_PREFIX, HIDDEN_LOCATION, HIDDEN_PROJECT_ID, HIDDEN_PROJECT_NAME, MAX_ACCOUNTS,
    MAX_FRAME, MAX_INVITE_SECONDS, MAX_PEERS,
};

use std::time::{SystemTime, UNIX_EPOCH};

pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "peer configuration is invalid (only explicit private or loopback addresses are allowed)"
    )]
    InvalidConfig,
    #[error("peer identity or key state is missing or invalid")]
    NotInitialized,
    #[error("a different peer configuration already exists")]
    AlreadyInitialized,
    #[error(
        "host address is locked by a pending invitation, enrolled device, or retired enrollment; do not silently move the original endpoint"
    )]
    EndpointLocked,
    #[error("host identity or listen endpoint changed; refresh the intended host before acting")]
    HostBindingChanged,
    #[error("host is not running at the confirmed endpoint")]
    HostNotRunning,
    #[error("agent is already enrolled; no new enrollment was attempted")]
    AlreadyJoined,
    #[error("peer state is busy; no fallback was attempted")]
    Busy,
    #[error("peer private storage is unavailable or permissions are unsafe")]
    PrivateStorage,
    #[error("peer state could not be validated or persisted")]
    State,
    #[error(
        "peer state write could not be confirmed; temporary data may remain in its original protected storage; inspect privately before retrying"
    )]
    StateRetained,
    #[error("invalid, unsupported, or oversized peer request")]
    InvalidRequest,
    #[error("LAN discovery failed; use a trusted manual invitation or retry discovery explicitly")]
    Discovery,
    #[error("peer TLS authentication or certificate setup failed")]
    Tls,
    #[error("this invitation was rejected (expired, used, or wrong device/host)")]
    InviteRejected,
    #[error("peer authentication or host binding was rejected")]
    Unauthorized,
    #[error("the agent's enrollment was revoked")]
    Revoked,
    #[error("peer device identity is not present")]
    UnknownDevice,
    #[error("peer registry capacity reached")]
    Capacity,
    #[error(
        "peer enrollment result is uncertain; inspect the host roster before any new enrollment"
    )]
    EnrollmentUncertain,
    #[error("a pending invitation already exists; inspect and cancel that exact generation before issuing another")]
    PendingInvitation,
    #[error("this device identity was cancelled and retired; initialize a fresh peer identity only after explicit recovery review")]
    AbandonedEnrollment,
    #[error("the running Host does not support this enrollment registry format; stop the original Host in its own terminal, upgrade to the matching executable, explicitly restart it at the same endpoint, and re-inspect before registry changes")]
    EnrollmentCapabilityUnavailable,
    #[error("the exact enrollment generation is unavailable; review the original Host before changing the peer identity")]
    EnrollmentReceiptUnavailable,
    #[error("the local clock is earlier than the signed receipt; check both clocks and explicitly review the same original receipt")]
    ReceiptNotYetValid,
    #[error("the signed receipt expired; request a fresh receipt from the original Host, not another invitation")]
    ReceiptExpired,
    #[error("heartbeat result is uncertain; inspect the host roster")]
    HeartbeatUncertain,
    #[error("peer I/O failed; check connectivity and local state")]
    Io(#[from] std::io::Error),
}
fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::State)?
        .as_secs())
}

#[cfg(test)]
mod tests;
