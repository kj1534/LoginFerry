//! Explicit Windows file-only conflict recovery. Never carries credential bytes,
//! hashes, identities, token data, or native paths across the wire.
use crate::AgyCredentialConflict;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgyRepairHealth {
    Valid,
    Unverified,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgyRepairTarget {
    /// Opaque local saved-slot selector; not an OAuth identifier or secret.
    pub credential_id: String,
    pub alias: String,
    pub auth_method: Option<String>,
    pub project_id: Option<String>,
    pub location: Option<String>,
    pub health: AgyRepairHealth,
    pub eligible: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgyRepairTargetsData {
    pub targets: Vec<AgyRepairTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgyRepairPlan {
    pub target: AgyRepairTarget,
    pub conflicts: Vec<AgyCredentialConflict>,
    /// Random, single-use, local and short-lived; not an authorization secret.
    pub reviewed_binding: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgyRepairResult {
    pub target: AgyRepairTarget,
    /// Distinct outgoing non-target grants preserved in the local vault.
    pub archived_sources: u32,
    pub restored: bool,
}
