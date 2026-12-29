//! Local-only enrollment inspection and recovery records. These are not v1
//! network operations. No invitation secret, private key, or provider data is
//! returned by inspection or put into a public enrolment receipt.
use crate::{
    agent::AgentBinding,
    now, tls,
    wire::{bind_valid, id_valid, HeartbeatReceipt, Invitation},
    Error, Result,
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostBinding {
    pub host_id: String,
    pub endpoint: SocketAddr,
    pub host_fingerprint: String,
}

impl HostBinding {
    pub fn valid(&self) -> bool {
        id_valid(&self.host_id)
            && id_valid(&self.host_fingerprint)
            && bind_valid(self.endpoint)
            && self.endpoint.port() != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingEnrollment {
    pub device_id: String,
    pub host: HostBinding,
    /// Domain-separated identifier of the one-time invitation generation.
    /// This is not the invitation secret or its registry authentication digest.
    pub generation: String,
}

impl PendingEnrollment {
    pub fn valid(&self) -> bool {
        id_valid(&self.device_id) && self.host.valid() && id_valid(&self.generation)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentEnrollmentInspection {
    Uninitialized,
    Ready {
        device_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rotation: Option<PeerIdentityRotationReceipt>,
    },
    Joining {
        pending: PendingEnrollment,
    },
    /// The previous format persisted only a Host ID. Do not infer its original
    /// endpoint or trust anchor from a currently displayed Host.
    LegacyJoining {
        device_id: String,
        host_id: String,
    },
    Joined {
        binding: AgentBinding,
        generation: Option<String>,
        #[serde(default)]
        host_verification_pending: bool,
    },
}

impl AgentEnrollmentInspection {
    /// Structural validation only. A caller must also verify the actual
    /// transport/principal/scope that produced this inspection.
    pub fn valid(&self) -> bool {
        match self {
            Self::Uninitialized => true,
            Self::Ready {
                device_id,
                rotation,
            } => {
                id_valid(device_id)
                    && rotation.as_ref().is_none_or(|receipt| {
                        receipt.valid() && receipt.new_device_id == *device_id
                    })
            }
            Self::Joining { pending } => pending.valid(),
            Self::LegacyJoining { device_id, host_id } => id_valid(device_id) && id_valid(host_id),
            Self::Joined {
                binding,
                generation,
                host_verification_pending,
            } => {
                valid_agent_binding(binding)
                    && generation.as_deref().is_none_or(id_valid)
                    && (!host_verification_pending || generation.is_some())
            }
        }
    }
}

fn valid_agent_binding(binding: &AgentBinding) -> bool {
    id_valid(&binding.device_id)
        && id_valid(&binding.host_id)
        && id_valid(&binding.host_fingerprint)
        && id_valid(&binding.client_fingerprint)
        && bind_valid(binding.endpoint)
        && binding.endpoint.port() != 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedAgentEnrollmentInspection {
    /// Canonical peer state root digest. Compare actual OS principal and
    /// negotiated transport identity separately; this is not authentication.
    pub scope_id: String,
    pub inspection: AgentEnrollmentInspection,
}

impl ScopedAgentEnrollmentInspection {
    pub fn valid(&self) -> bool {
        id_valid(&self.scope_id) && self.inspection.valid()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicReceiptState {
    Available,
    LegacyUnavailable,
    InvalidOrExpired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostEnrollmentState {
    Absent,
    Pending {
        generation: String,
        expires_at: u64,
        active: bool,
    },
    /// A canceled invitation leaves an irrevocable device-ID tombstone.
    /// It is not an absent/new device and cannot be invited again.
    Cancelled {
        generation: String,
    },
    Enrolled {
        client_fingerprint: String,
        generation: Option<String>,
        public_receipt: PublicReceiptState,
        revision: u64,
    },
    Revoked {
        client_fingerprint: String,
        generation: Option<String>,
        revision: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostEnrollmentInspection {
    pub host: HostBinding,
    pub device_id: String,
    pub state: HostEnrollmentState,
}

impl HostEnrollmentInspection {
    /// Structural validation only, not a signature or Host authentication.
    pub fn valid(&self) -> bool {
        self.host.valid()
            && id_valid(&self.device_id)
            && match &self.state {
                HostEnrollmentState::Absent => true,
                HostEnrollmentState::Cancelled { generation } => id_valid(generation),
                HostEnrollmentState::Pending {
                    generation,
                    expires_at,
                    ..
                } => id_valid(generation) && *expires_at > 0,
                HostEnrollmentState::Enrolled {
                    client_fingerprint,
                    generation,
                    public_receipt,
                    ..
                } => {
                    id_valid(client_fingerprint)
                        && match public_receipt {
                            PublicReceiptState::LegacyUnavailable => generation.is_none(),
                            PublicReceiptState::Available
                            | PublicReceiptState::InvalidOrExpired => {
                                generation.as_deref().is_some_and(id_valid)
                            }
                        }
                }
                HostEnrollmentState::Revoked {
                    client_fingerprint,
                    generation,
                    ..
                } => id_valid(client_fingerprint) && generation.as_deref().is_none_or(id_valid),
            }
    }
}

/// Read-only checkpoint of one exact peer in a demonstrably running local
/// listener epoch. Pending invitation baseline has no certificate or received
/// heartbeat; an enrolled peer may have historical offline state. Keep this
/// local to the reviewed workflow, not a mobile-facing bearer or authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatCheckpoint {
    pub host: HostBinding,
    pub device_id: String,
    pub listener_epoch: String,
    pub receipt_capable: bool,
    pub revision: u64,
    pub client_fingerprint: Option<String>,
    pub last_seen: Option<u64>,
    pub online: bool,
}

impl HeartbeatCheckpoint {
    /// Validate structure only; the caller must obtain actual checkpoints
    /// from the same trusted local Host and checked store scope.
    pub fn valid(&self) -> bool {
        self.host.valid()
            && id_valid(&self.device_id)
            && id_valid(&self.listener_epoch)
            && match self.client_fingerprint.as_deref() {
                None => self.revision == 0 && self.last_seen.is_none() && !self.online,
                Some(fingerprint) if id_valid(fingerprint) => {
                    if self.revision == 0 {
                        self.last_seen.is_none() && !self.online
                    } else {
                        self.last_seen.is_some_and(|seen| seen > 0)
                    }
                }
                Some(_) => false,
            }
    }

    /// Positive current-listener growth. For a known already-running Agent
    /// this can be observed without starting a competing poller. A caller
    /// must separately verify the exact persistent task/Agent binding.
    pub fn advanced_after(&self, baseline: &Self) -> bool {
        self.valid()
            && baseline.valid()
            && self.host == baseline.host
            && self.device_id == baseline.device_id
            && self.listener_epoch == baseline.listener_epoch
            && self.receipt_capable == baseline.receipt_capable
            && self.online
            && self.revision > baseline.revision
            && self.client_fingerprint.is_some()
            && baseline
                .client_fingerprint
                .as_ref()
                .is_none_or(|fingerprint| self.client_fingerprint.as_ref() == Some(fingerprint))
    }

    /// Confirm the *exact* response from a dispatch after the supplied live
    /// baseline. Neither an earlier matching receipt nor a later unrelated
    /// registry row is accepted as that dispatch's completion.
    pub fn confirms_after(&self, baseline: &Self, receipt: &HeartbeatReceipt) -> bool {
        self.advanced_after(baseline)
            && receipt.host_id == self.host.host_id
            && receipt.device_id == self.device_id
            && self.client_fingerprint.as_deref() == Some(receipt.client_fingerprint.as_str())
            && receipt.revision == self.revision
            && Some(receipt.received_at) == self.last_seen
    }
}

/// Maximum validity of an explicitly exported abandonment proof. Old claims
/// are never refreshed implicitly; the original Host must re-export after a
/// new user review of its durable tombstone or revoked registry entry.
pub const MAX_ABANDONMENT_SECONDS: u64 = 600;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "disposition", rename_all = "snake_case", deny_unknown_fields)]
pub enum AbandonmentDisposition {
    Cancelled,
    Revoked {
        client_fingerprint: String,
        legacy_generation: bool,
    },
}

impl AbandonmentDisposition {
    fn valid(&self) -> bool {
        match self {
            Self::Cancelled => true,
            Self::Revoked {
                client_fingerprint, ..
            } => id_valid(client_fingerprint),
        }
    }
}

/// Historical, non-bearer provenance of one peer-only identity rotation.
/// This remains readable after the original signed proof expires and is not
/// permission to rotate again or issue a new invitation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerIdentityRotationReceipt {
    pub original_pending: PendingEnrollment,
    pub new_device_id: String,
    pub disposition: AbandonmentDisposition,
    pub proof_id: String,
    pub rotated_at: u64,
}

impl PeerIdentityRotationReceipt {
    pub fn valid(&self) -> bool {
        self.original_pending.valid()
            && id_valid(&self.new_device_id)
            && self.original_pending.device_id != self.new_device_id
            && self.disposition.valid()
            && id_valid(&self.proof_id)
            && self.rotated_at > 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbandonmentClaims {
    pub pending: PendingEnrollment,
    pub disposition: AbandonmentDisposition,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl AbandonmentClaims {
    pub(crate) fn new(
        pending: PendingEnrollment,
        disposition: AbandonmentDisposition,
    ) -> Result<Self> {
        let issued_at = now()?;
        let expires_at = issued_at
            .checked_add(MAX_ABANDONMENT_SECONDS)
            .ok_or(Error::State)?;
        let claims = Self {
            pending,
            disposition,
            issued_at,
            expires_at,
        };
        if !claims.valid() {
            return Err(Error::InvalidConfig);
        }
        Ok(claims)
    }

    pub fn valid(&self) -> bool {
        self.pending.valid()
            && self.issued_at > 0
            && self
                .expires_at
                .checked_sub(self.issued_at)
                .is_some_and(|ttl| ttl > 0 && ttl <= MAX_ABANDONMENT_SECONDS)
            && self.disposition.valid()
    }

    pub(crate) fn payload(&self) -> Result<Vec<u8>> {
        if !self.valid() {
            return Err(Error::InvalidConfig);
        }
        // Disjoint from TLS handshake signatures, CSRs, invitations, and
        // other local message families. Claims are closed fixed-schema
        // structs, no caller-controlled JSON map ordering or raw bytes.
        let mut bytes = b"loginferry-peer-abandonment-v1\0".to_vec();
        bytes.extend(serde_json::to_vec(self).map_err(|_| Error::State)?);
        Ok(bytes)
    }
}

/// A locally authorized original Host signs this bounded public assertion.
/// The Agent must verify against its original pinned CA and exact durable
/// pending marker; untrusted HostInspection JSON is never sufficient. No
/// private key, invitation, credentials or provider contents; keep out of
/// ordinary UI/diagnostic serialization nevertheless.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbandonmentReceipt {
    pub claims: AbandonmentClaims,
    pub host_ca_der: String,
    pub host_server_cert_der: String,
    pub signature: String,
}

impl AbandonmentReceipt {
    pub(crate) fn structurally_valid(&self) -> bool {
        self.claims.valid()
            && !self.host_ca_der.is_empty()
            && self.host_ca_der.len() <= 16 * 1024
            && !self.host_server_cert_der.is_empty()
            && self.host_server_cert_der.len() <= 16 * 1024
            && !self.signature.is_empty()
            && self.signature.len() <= 128
    }

    /// Domain-separated identity of this exact signed public artifact.
    /// This is correlation for an already verified rotation, not signature
    /// verification; freshness is required for a new mutation.
    pub fn proof_id(&self) -> Result<String> {
        if !self.structurally_valid() {
            return Err(Error::InvalidConfig);
        }
        let mut bytes = b"loginferry-peer-rotation-proof-v1\0".to_vec();
        bytes.extend(serde_json::to_vec(self).map_err(|_| Error::State)?);
        Ok(tls::digest(&bytes))
    }

    /// Structural, lifetime, pinned chain, serverAuth/name and actual ECDSA
    /// signature validation. The caller still compares claims.pending with
    /// its own recorded pending identity and supplies explicit approval.
    pub fn validate(&self) -> Result<()> {
        self.validate_at(now()?)
    }

    pub(crate) fn validate_at(&self, observed: u64) -> Result<()> {
        self.verify_attestation()?;
        check_receipt_time(observed, self.claims.issued_at, self.claims.expires_at)
    }

    // The original Host can refresh an expired disposition only after
    // independently verifying its signed tombstone; a timestamp is not proof.
    pub(crate) fn verify_attestation(&self) -> Result<()> {
        if !self.structurally_valid()
            || matches!(
                self.claims.disposition,
                AbandonmentDisposition::Revoked {
                    legacy_generation: true,
                    ..
                }
            )
            || tls::cert_fingerprint(&self.host_ca_der)?
                != self.claims.pending.host.host_fingerprint
        {
            return Err(Error::Unauthorized);
        }
        tls::verify_host_proof(
            &self.host_ca_der,
            &self.host_server_cert_der,
            &self.claims.payload()?,
            &self.signature,
        )
    }
}

/// Public certificate material from a locally authenticated Host registry.
/// It is not an invitation, proof of liveness or authentication by itself.
/// Only transfer through an already trusted local/SSH path for an explicitly
/// reviewed recovery. No Debug or ordinary HostOverview representation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicEnrollmentReceipt {
    pub binding: AgentBinding,
    pub generation: String,
    pub host_ca_der: String,
    pub client_cert_der: String,
    pub host_server_cert_der: String,
    pub exported_at: u64,
    pub signature: String,
}

const MAX_ENROLLMENT_EXPORT_AGE: u64 = 600;

impl PublicEnrollmentReceipt {
    /// Called only after the original local registry checks its exact active grant.
    /// Attest the correlation fields, not just the client certificate's validity.
    pub(crate) fn attest(
        keys: &tls::HostKeys,
        binding: AgentBinding,
        generation: String,
        client_cert_der: String,
    ) -> Result<Self> {
        let exported_at = now()?;
        let payload = Self::payload(&binding, &generation, exported_at)?;
        let (host_ca_der, host_server_cert_der, signature) = keys.sign_host_proof(&payload)?;
        Ok(Self {
            binding,
            generation,
            host_ca_der,
            client_cert_der,
            host_server_cert_der,
            exported_at,
            signature,
        })
    }

    fn payload(binding: &AgentBinding, generation: &str, exported_at: u64) -> Result<Vec<u8>> {
        let mut data = b"loginferry-peer-enrollment-export-v1\0".to_vec();
        data.extend(
            serde_json::to_vec(&(binding, generation, exported_at)).map_err(|_| Error::State)?,
        );
        Ok(data)
    }

    pub(crate) fn host(&self) -> HostBinding {
        HostBinding {
            host_id: self.binding.host_id.clone(),
            endpoint: self.binding.endpoint,
            host_fingerprint: self.binding.host_fingerprint.clone(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_at(now()?)
    }

    pub(crate) fn validate_at(&self, observed: u64) -> Result<()> {
        if !valid_agent_binding(&self.binding)
            || !id_valid(&self.generation)
            || self.exported_at == 0
            || self.host_ca_der.len() > 16 * 1024
            || self.client_cert_der.len() > 16 * 1024
            || self.host_server_cert_der.len() > 16 * 1024
            || self.signature.len() > 128
            || tls::cert_fingerprint(&self.host_ca_der)? != self.binding.host_fingerprint
            || tls::cert_fingerprint(&self.client_cert_der)? != self.binding.client_fingerprint
        {
            return Err(Error::Unauthorized);
        }
        tls::verify_host_proof(
            &self.host_ca_der,
            &self.host_server_cert_der,
            &Self::payload(&self.binding, &self.generation, self.exported_at)?,
            &self.signature,
        )?;
        tls::verify_client_certificate(&self.host_ca_der, &self.client_cert_der)?;
        let expires = self
            .exported_at
            .checked_add(MAX_ENROLLMENT_EXPORT_AGE)
            .ok_or(Error::Unauthorized)?;
        check_receipt_time(observed, self.exported_at, expires)
    }
}

fn check_receipt_time(observed: u64, issued: u64, expires: u64) -> Result<()> {
    if observed < issued {
        Err(Error::ReceiptNotYetValid)
    } else if observed >= expires {
        Err(Error::ReceiptExpired)
    } else {
        Ok(())
    }
}

impl Invitation {
    /// Correlate the exact already-validated invitation with the local
    /// pending generation, without exporting its secret or registry digest.
    pub fn enrollment_generation(&self) -> String {
        generation(&tls::digest(self.secret.as_bytes()))
    }
}

/// Non-bearer correlation of one invite generation, derivable by both parties
/// without changing v1 network messages. Never expose the registry's direct
/// authentication digest; domain-separate the public generation identifier.
pub(crate) fn generation(invite_digest: &str) -> String {
    tls::digest(format!("loginferry-peer-enrollment-v1\0{invite_digest}").as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_inspection_validators_reject_contradictions_and_unknown_fields() {
        let host = HostBinding {
            host_id: "a".repeat(64),
            endpoint: "127.0.0.1:34177".parse().unwrap(),
            host_fingerprint: "b".repeat(64),
        };
        let pending = PendingEnrollment {
            device_id: "c".repeat(64),
            host: host.clone(),
            generation: "d".repeat(64),
        };
        let scoped = ScopedAgentEnrollmentInspection {
            scope_id: "e".repeat(64),
            inspection: AgentEnrollmentInspection::Joining {
                pending: pending.clone(),
            },
        };
        assert!(scoped.valid());
        let mut wire = serde_json::to_value(&scoped).unwrap();
        wire["inspection"]["pending"]["secret"] = serde_json::json!("synthetic-unexpected");
        assert!(serde_json::from_value::<ScopedAgentEnrollmentInspection>(wire).is_err());
        let mut invalid = scoped;
        invalid.scope_id = "not-a-scope".into();
        assert!(!invalid.valid());

        let inspection = |generation, public_receipt| HostEnrollmentInspection {
            host: host.clone(),
            device_id: pending.device_id.clone(),
            state: HostEnrollmentState::Enrolled {
                client_fingerprint: "f".repeat(64),
                generation,
                public_receipt,
                revision: 0,
            },
        };
        assert!(inspection(None, PublicReceiptState::LegacyUnavailable).valid());
        assert!(inspection(
            Some(pending.generation.clone()),
            PublicReceiptState::Available
        )
        .valid());
        assert!(!inspection(None, PublicReceiptState::Available).valid());
        assert!(!inspection(
            Some(pending.generation.clone()),
            PublicReceiptState::LegacyUnavailable
        )
        .valid());
        assert!(!inspection(Some("invalid".into()), PublicReceiptState::InvalidOrExpired).valid());
    }
}
