use crate::{
    agent::AgentBinding,
    enrollment::{
        generation, AbandonmentClaims, AbandonmentDisposition, AbandonmentReceipt,
        HeartbeatCheckpoint, HostBinding, HostEnrollmentInspection, HostEnrollmentState,
        PendingEnrollment, PublicEnrollmentReceipt, PublicReceiptState,
    },
    now,
    store::Store,
    tls,
    wire::*,
    Error, Result,
};
use serde::{Deserialize, Serialize};
use std::{
    net::{SocketAddr, TcpListener, TcpStream},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const DEFAULT_PORT: u16 = 34177;
const WORKERS: usize = 8;
// Canceled exact identities remain retired; do not silently trim these
// durable tombstones and then accept/reissue the old device ID. Bound the
// separately stored history without consuming the live device limit.
const MAX_CANCELLED: usize = 256;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Capability {
    ReadOnly,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    // Only invitations explicitly issued via the manual reissue workflow
    // may be replaced there. Missing (including a pre-upgrade record) fails closed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    manual_replaceable: bool,
    device_id: String,
    name: String,
    capability: Capability,
    digest: String,
    issued_at: u64,
    expires_at: u64,
}
/// The original signed public certificate is committed with consumption of
/// the sole invitation. Never persist a second grant or the invite secret.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuedEnrollment {
    generation: String,
    client_cert_der: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Device {
    id: String,
    name: String,
    capability: Capability,
    client_fingerprint: String,
    revoked: bool,
    last_seen: Option<u64>,
    snapshot: Option<AgentSnapshot>,
    epoch: Option<String>,
    revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    issued_enrollment: Option<IssuedEnrollment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    abandonment_receipt: Option<AbandonmentReceipt>,
}
impl Device {
    fn online_in(&self, running: bool, epoch: Option<&str>, observed: u64) -> bool {
        running
            && !self.revoked
            && self.epoch.is_some()
            && self.epoch.as_deref() == epoch
            && self.last_seen.is_some_and(|seen| {
                observed
                    .checked_sub(seen)
                    .is_some_and(|age| age <= FRESH_SECONDS)
            })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostState {
    version: u16,
    host_id: String,
    name: String,
    endpoint: SocketAddr,
    keys: tls::HostKeys,
    epoch: Option<String>,
    // Capability belongs to the live listener epoch, never a disk binary
    // version or old runner lock alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt_capability_epoch: Option<String>,
    // Separate disk-format capability: an earlier recovery-capable runner
    // may understand receipts but not the pending-invitation provenance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    registry_write_epoch: Option<String>,
    invited: Vec<Pending>,
    devices: Vec<Device>,
    /// Retired exact invitation generations, with their original signed
    /// public abandonment proof. Never share via overview/heartbeat.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cancelled: Vec<AbandonmentReceipt>,
}
impl HostState {
    fn receipt_capable(&self) -> bool {
        self.epoch.is_some() && self.receipt_capability_epoch == self.epoch
    }

    fn registry_write_capable(&self) -> bool {
        self.receipt_capable() && self.registry_write_epoch == self.epoch
    }

    fn signed_abandonment(
        &self,
        pending: PendingEnrollment,
        disposition: AbandonmentDisposition,
    ) -> Result<AbandonmentReceipt> {
        let claims = AbandonmentClaims::new(pending, disposition)?;
        let (host_ca_der, host_server_cert_der, signature) =
            self.keys.sign_host_proof(&claims.payload()?)?;
        let receipt = AbandonmentReceipt {
            claims,
            host_ca_der,
            host_server_cert_der,
            signature,
        };
        receipt.validate()?;
        Ok(receipt)
    }

    fn binding(&self) -> Result<HostBinding> {
        Ok(HostBinding {
            host_id: self.host_id.clone(),
            endpoint: self.endpoint,
            host_fingerprint: tls::cert_fingerprint(&self.keys.ca_cert)?,
        })
    }

    fn check_exact(&self, expected: &HostBinding) -> Result<()> {
        if !expected.valid() {
            return Err(Error::InvalidConfig);
        }
        if self.binding()? != *expected {
            return Err(Error::HostBindingChanged);
        }
        Ok(())
    }

    fn check_selected(&self, expected: (&str, SocketAddr, Option<&str>)) -> Result<()> {
        let (id, endpoint, fingerprint) = expected;
        self.check_binding(id, endpoint)?;
        if let Some(pin) = fingerprint {
            self.check_exact(&HostBinding {
                host_id: id.into(),
                endpoint,
                host_fingerprint: pin.into(),
            })?;
        }
        Ok(())
    }

    fn check_binding(&self, expected_host_id: &str, expected_endpoint: SocketAddr) -> Result<()> {
        if !id_valid(expected_host_id)
            || !bind_valid(expected_endpoint)
            || expected_endpoint.port() == 0
        {
            return Err(Error::InvalidConfig);
        }
        if self.host_id != expected_host_id || self.endpoint != expected_endpoint {
            return Err(Error::HostBindingChanged);
        }
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        if self.version != VERSION
            || !id_valid(&self.host_id)
            || !label_valid(&self.name, 128)
            || !bind_valid(self.endpoint)
            || self.endpoint.port() == 0
            || self.devices.len() + self.invited.len() > MAX_PEERS
            || self.cancelled.len() > MAX_CANCELLED
            || self.epoch.as_ref().is_some_and(|e| !id_valid(e))
            || self
                .receipt_capability_epoch
                .as_ref()
                .is_some_and(|e| !id_valid(e) || self.epoch.as_ref() != Some(e))
            || self.registry_write_epoch.as_ref().is_some_and(|e| {
                !id_valid(e) || self.epoch.as_ref() != Some(e) || !self.receipt_capable()
            })
        {
            return Err(Error::State);
        }
        let mut ids = std::collections::HashSet::new();
        let binding = self.binding()?;
        for device in &self.devices {
            if !id_valid(&device.id)
                || !label_valid(&device.name, 128)
                || !id_valid(&device.client_fingerprint)
                || !ids.insert(&device.id)
                || device.epoch.as_ref().is_some_and(|e| !id_valid(e))
                || device.last_seen.is_some() != device.snapshot.is_some()
                || device.last_seen.is_some() != device.epoch.is_some()
                || (device.revision == 0) != device.last_seen.is_none()
                || device.issued_enrollment.as_ref().is_some_and(|issued| {
                    !id_valid(&issued.generation)
                        || tls::cert_fingerprint(&issued.client_cert_der)
                            .ok()
                            .as_deref()
                            != Some(device.client_fingerprint.as_str())
                })
                || device.abandonment_receipt.as_ref().is_some_and(|receipt| {
                    !device.revoked
                        || !receipt.structurally_valid()
                        || receipt.claims.pending.host != binding
                        || receipt.claims.pending.device_id != device.id
                        || receipt.claims.disposition
                            != (AbandonmentDisposition::Revoked {
                                client_fingerprint: device.client_fingerprint.clone(),
                                legacy_generation: device.issued_enrollment.is_none(),
                            })
                        || device.issued_enrollment.as_ref().is_some_and(|issued| {
                            issued.generation != receipt.claims.pending.generation
                        })
                })
                || device
                    .snapshot
                    .as_ref()
                    .is_some_and(|s| s.validate().is_err())
            {
                return Err(Error::State);
            }
        }
        for invite in &self.invited {
            if !id_valid(&invite.device_id)
                || !label_valid(&invite.name, 128)
                || !id_valid(&invite.digest)
                || !ids.insert(&invite.device_id)
                || invite
                    .expires_at
                    .checked_sub(invite.issued_at)
                    .is_none_or(|ttl| ttl == 0 || ttl > MAX_INVITE_SECONDS)
            {
                return Err(Error::State);
            }
        }
        for receipt in &self.cancelled {
            if !receipt.structurally_valid()
                || receipt.claims.pending.host != binding
                || receipt.claims.disposition != AbandonmentDisposition::Cancelled
                || !ids.insert(&receipt.claims.pending.device_id)
            {
                return Err(Error::State);
            }
        }
        Ok(())
    }
}
/// A handle to one Host's private state. Each public operation reloads durable
/// state under the same cross-process lock; there is no in-memory stale registry.
#[derive(Clone)]
pub struct Host {
    store: Store,
}
impl Host {
    /// Explicitly initialize, never silently overwrite or rebind existing state.
    /// Port zero is supported for local test/development; the allocated literal
    /// loopback endpoint is persisted. A later bind race fails visibly.
    pub fn init(root: &Path, name: &str, bind: SocketAddr) -> Result<Self> {
        if !label_valid(name, 128)
            || !bind_valid(bind)
            || (bind.port() == 0 && !bind.ip().is_loopback())
        {
            return Err(Error::InvalidConfig);
        }
        let host = Self {
            store: Store::create(root)?,
        };
        let _lock = host.store.state_lock()?;
        if let Some(existing) = host.store.load::<HostState>()? {
            existing.validate()?;
            if existing.name == name
                && existing.endpoint.ip() == bind.ip()
                && (bind.port() == 0 || existing.endpoint.port() == bind.port())
            {
                return Ok(host);
            }
            return Err(Error::AlreadyInitialized);
        }
        let endpoint = if bind.port() == 0 {
            TcpListener::bind(bind)?.local_addr()?
        } else {
            bind
        };
        let host_id = tls::random_id()?;
        let state = HostState {
            version: VERSION,
            keys: tls::HostKeys::generate(&host_id)?,
            host_id,
            name: name.into(),
            endpoint,
            epoch: None,
            receipt_capability_epoch: None,
            registry_write_epoch: None,
            invited: Vec::new(),
            devices: Vec::new(),
            cancelled: Vec::new(),
        };
        host.store.save(&state)?;
        Ok(host)
    }
    pub fn open(root: &Path) -> Result<Self> {
        let host = Self {
            store: Store::open(root)?,
        };
        let _lock = host.store.state_lock()?;
        host.state()?;
        Ok(host)
    }
    /// Public binding of the currently selected local Host, read under the
    /// same lock as its registry. Endpoint, identity and trust anchor belong
    /// to one observation.
    pub fn binding(&self) -> Result<HostBinding> {
        let _lock = self.store.state_lock()?;
        self.state()?.binding()
    }

    pub fn scope_id(&self) -> Result<String> {
        self.store.scope_id()
    }

    /// Check the active listener's capability, independently of the installed
    /// CLI version. Old running Host processes never acquire this marker by
    /// a later read or executable replacement.
    pub fn receipt_capability(&self, expected: &HostBinding) -> Result<bool> {
        let _lock = self.store.state_lock()?;
        let state = self.state()?;
        state.check_exact(expected)?;
        if !self.running_locked(&state)? {
            return Err(Error::HostNotRunning);
        }
        Ok(state.registry_write_capable())
    }

    /// Inspect one exact device without exposing invitation credentials,
    /// certificate bytes, or moving the registry. Absent requires a successful
    /// read of this precise Host, not a failed or unreachable lookup.
    pub fn inspect_enrollment(
        &self,
        expected: &HostBinding,
        device_id: &str,
    ) -> Result<HostEnrollmentInspection> {
        if !id_valid(device_id) {
            return Err(Error::InvalidConfig);
        }
        let _lock = self.store.state_lock()?;
        let state = self.state()?;
        state.check_exact(expected)?;
        let view = if let Some(device) = state.devices.iter().find(|d| d.id == device_id) {
            let generation = device
                .issued_enrollment
                .as_ref()
                .map(|issued| issued.generation.clone());
            if device.revoked {
                HostEnrollmentState::Revoked {
                    client_fingerprint: device.client_fingerprint.clone(),
                    generation,
                    revision: device.revision,
                }
            } else {
                let public_receipt = match &device.issued_enrollment {
                    None => PublicReceiptState::LegacyUnavailable,
                    Some(issued)
                        if tls::verify_client_certificate(
                            &state.keys.ca_cert,
                            &issued.client_cert_der,
                        )
                        .is_ok() =>
                    {
                        PublicReceiptState::Available
                    }
                    Some(_) => PublicReceiptState::InvalidOrExpired,
                };
                HostEnrollmentState::Enrolled {
                    client_fingerprint: device.client_fingerprint.clone(),
                    generation,
                    public_receipt,
                    revision: device.revision,
                }
            }
        } else if let Some(retired) = state
            .cancelled
            .iter()
            .find(|receipt| receipt.claims.pending.device_id == device_id)
        {
            HostEnrollmentState::Cancelled {
                generation: retired.claims.pending.generation.clone(),
            }
        } else if let Some(pending) = state.invited.iter().find(|i| i.device_id == device_id) {
            let observed = now()?;
            HostEnrollmentState::Pending {
                generation: generation(&pending.digest),
                expires_at: pending.expires_at,
                active: pending.issued_at <= observed && observed < pending.expires_at,
            }
        } else {
            HostEnrollmentState::Absent
        };
        Ok(HostEnrollmentInspection {
            host: expected.clone(),
            device_id: device_id.into(),
            state: view,
        })
    }

    /// Export only the exact original, currently unrevoked PUBLIC certificate
    /// from this Host's authoritative local registry. No grant is issued or
    /// re-issued; the old peer format without a stored certificate cannot be
    /// recovered by inventing another certificate. The caller must compare
    /// the fresh Host state again before a subsequent bound heartbeat.
    pub fn public_enrollment_receipt_bound(
        &self,
        expected: &HostBinding,
        device_id: &str,
        expected_generation: &str,
        expected_client_fingerprint: &str,
    ) -> Result<PublicEnrollmentReceipt> {
        if !id_valid(device_id)
            || !id_valid(expected_generation)
            || !id_valid(expected_client_fingerprint)
        {
            return Err(Error::InvalidConfig);
        }
        let _lock = self.store.state_lock()?;
        let state = self.state()?;
        state.check_exact(expected)?;
        if !self.running_locked(&state)? {
            return Err(Error::HostNotRunning);
        }
        if !state.registry_write_capable() {
            return Err(Error::EnrollmentCapabilityUnavailable);
        }
        let device = state
            .devices
            .iter()
            .find(|d| d.id == device_id)
            .ok_or(Error::UnknownDevice)?;
        if device.client_fingerprint != expected_client_fingerprint {
            return Err(Error::Unauthorized);
        }
        if device.revoked {
            return Err(Error::Revoked);
        }
        let issued = device
            .issued_enrollment
            .as_ref()
            .ok_or(Error::EnrollmentReceiptUnavailable)?;
        if issued.generation != expected_generation {
            return Err(Error::Unauthorized);
        }
        let receipt = PublicEnrollmentReceipt::attest(
            &state.keys,
            AgentBinding {
                device_id: device.id.clone(),
                host_id: state.host_id.clone(),
                endpoint: state.endpoint,
                host_fingerprint: expected.host_fingerprint.clone(),
                client_fingerprint: device.client_fingerprint.clone(),
            },
            issued.generation.clone(),
            issued.client_cert_der.clone(),
        )?;
        receipt.validate()?;
        Ok(receipt)
    }

    /// Cancel only the exact outstanding invitation generation reviewed by
    /// the operator. Never revoke an already-enrolled device as a side effect.
    pub fn cancel_pending_bound(
        &self,
        expected: &HostBinding,
        device_id: &str,
        expected_generation: &str,
    ) -> Result<HostEnrollmentInspection> {
        if !id_valid(device_id) || !id_valid(expected_generation) {
            return Err(Error::InvalidConfig);
        }
        let _lock = self.store.state_lock()?;
        let mut state = self.state()?;
        state.check_exact(expected)?;
        self.require_registry_write_capability(&state)?;
        if state.devices.iter().any(|d| d.id == device_id) {
            return Err(Error::AlreadyJoined);
        }
        if let Some(existing) = state
            .cancelled
            .iter()
            .find(|receipt| receipt.claims.pending.device_id == device_id)
        {
            // Lost cancel stdout: this exact generation has already been
            // permanently retired, so return authoritative readback.
            if existing.claims.pending.generation != expected_generation {
                return Err(Error::Unauthorized);
            }
        } else {
            let index = state
                .invited
                .iter()
                .position(|pending| pending.device_id == device_id)
                .ok_or(Error::UnknownDevice)?;
            if generation(&state.invited[index].digest) != expected_generation {
                return Err(Error::Unauthorized);
            }
            if state.cancelled.len() >= MAX_CANCELLED {
                return Err(Error::Capacity);
            }
            let pending = PendingEnrollment {
                device_id: device_id.into(),
                host: expected.clone(),
                generation: expected_generation.into(),
            };
            let receipt = state.signed_abandonment(pending, AbandonmentDisposition::Cancelled)?;
            state.invited.swap_remove(index);
            state.cancelled.push(receipt);
            self.store.save(&state)?;
        }
        Ok(HostEnrollmentInspection {
            host: expected.clone(),
            device_id: device_id.into(),
            state: HostEnrollmentState::Cancelled {
                generation: expected_generation.into(),
            },
        })
    }

    /// Explicitly export the exact original Host's signed abandonment
    /// receipt. A fresh proof can be re-issued only from the same permanent
    /// cancellation tombstone or actually revoked registry record, never an
    /// absent, merely pending, still-enrolled or unrelated device.
    pub fn abandonment_receipt_bound(
        &self,
        pending: &PendingEnrollment,
        expected_client_fingerprint: Option<&str>,
    ) -> Result<AbandonmentReceipt> {
        if !pending.valid() || expected_client_fingerprint.is_some_and(|fp| !id_valid(fp)) {
            return Err(Error::InvalidConfig);
        }
        let _lock = self.store.state_lock()?;
        let mut state = self.state()?;
        state.check_exact(&pending.host)?;
        self.require_registry_write_capability(&state)?;
        if let Some(index) = state
            .cancelled
            .iter()
            .position(|receipt| receipt.claims.pending.device_id == pending.device_id)
        {
            let existing = &state.cancelled[index];
            if expected_client_fingerprint.is_some() || existing.claims.pending != *pending {
                return Err(Error::Unauthorized);
            }
            if now()? < existing.claims.expires_at {
                existing.validate()?;
                return Ok(existing.clone());
            }
            existing.verify_attestation()?;
            let renewed =
                state.signed_abandonment(pending.clone(), AbandonmentDisposition::Cancelled)?;
            state.cancelled[index] = renewed.clone();
            self.store.save(&state)?;
            return Ok(renewed);
        }
        let index = state
            .devices
            .iter()
            .position(|device| device.id == pending.device_id)
            .ok_or(Error::UnknownDevice)?;
        let device = &state.devices[index];
        let issued = device
            .issued_enrollment
            .as_ref()
            .ok_or(Error::EnrollmentReceiptUnavailable)?;
        if !device.revoked
            || expected_client_fingerprint != Some(device.client_fingerprint.as_str())
            || issued.generation != pending.generation
        {
            return Err(Error::Unauthorized);
        }
        let disposition = AbandonmentDisposition::Revoked {
            client_fingerprint: device.client_fingerprint.clone(),
            legacy_generation: false,
        };
        if let Some(existing) = &device.abandonment_receipt {
            if existing.claims.pending != *pending || existing.claims.disposition != disposition {
                return Err(Error::Unauthorized);
            }
            if now()? < existing.claims.expires_at {
                existing.validate()?;
                return Ok(existing.clone());
            }
            existing.verify_attestation()?;
        }
        let receipt = state.signed_abandonment(pending.clone(), disposition)?;
        state.devices[index].abandonment_receipt = Some(receipt.clone());
        self.store.save(&state)?;
        Ok(receipt)
    }

    /// Public trust-anchor digest only, never certificate/key bytes.
    pub fn fingerprint(&self) -> Result<String> {
        let _lock = self.store.state_lock()?;
        tls::cert_fingerprint(&self.state()?.keys.ca_cert)
    }
    fn state(&self) -> Result<HostState> {
        let state = self
            .store
            .load::<HostState>()?
            .ok_or(Error::NotInitialized)?;
        state.validate()?;
        Ok(state)
    }
    /// Explicitly change an unpaired Host's listen address, preserving its
    /// stable identity and CA. Both locks are held throughout the check/write;
    /// a running Host, outstanding invite, or any enrolled/revoked device
    /// refuses endpoint migration rather than stranding existing agents.
    pub fn reconfigure_unpaired(&self, expected_host_id: &str, new_bind: SocketAddr) -> Result<()> {
        self.reconfigure_inner(expected_host_id, None, new_bind)
    }
    /// Compare-and-set both displayed Host identity and endpoint under the
    /// same locks that protect listener start and registry changes.
    pub fn reconfigure_unpaired_bound(
        &self,
        expected_host_id: &str,
        expected_endpoint: SocketAddr,
        new_bind: SocketAddr,
    ) -> Result<()> {
        self.reconfigure_inner(expected_host_id, Some(expected_endpoint), new_bind)
    }
    fn reconfigure_inner(
        &self,
        expected_host_id: &str,
        expected_endpoint: Option<SocketAddr>,
        new_bind: SocketAddr,
    ) -> Result<()> {
        if !id_valid(expected_host_id)
            || !bind_valid(new_bind)
            || (new_bind.port() == 0 && !new_bind.ip().is_loopback())
        {
            return Err(Error::InvalidConfig);
        }
        let _state = self.store.state_lock()?;
        let _runner = self.store.lock("run.lock")?;
        let mut state = self.state()?;
        if let Some(endpoint) = expected_endpoint {
            state.check_binding(expected_host_id, endpoint)?;
        } else if state.host_id != expected_host_id {
            return Err(Error::Unauthorized);
        }
        if !state.devices.is_empty() || !state.cancelled.is_empty() || !state.invited.is_empty() {
            return Err(Error::EndpointLocked);
        }
        state.endpoint = if new_bind.port() == 0 {
            TcpListener::bind(new_bind)?.local_addr()?
        } else {
            new_bind
        };
        state.epoch = None;
        state.receipt_capability_epoch = None;
        state.registry_write_epoch = None;
        self.store.save(&state)
    }
    /// The expected device ID must be obtained from that Agent's own local
    /// initialization (or explicitly authorized SSH bootstrap), not an alias/IP.
    /// Issuing a new invite for the same not-yet-enrolled device cancels its
    /// previous pending invite. Already enrolled/revoked IDs are never reused.
    pub fn invite(&self, device_id: &str, name: &str, ttl: Duration) -> Result<Invitation> {
        self.invite_inner(device_id, name, ttl, None, false, true)
    }
    /// An invitation originating from a confirmed remote target must not
    /// silently follow a binding changed between check and issue.
    pub fn invite_bound(
        &self,
        device_id: &str,
        name: &str,
        ttl: Duration,
        expected_host_id: &str,
        expected_endpoint: SocketAddr,
        require_running: bool,
    ) -> Result<Invitation> {
        self.invite_inner(
            device_id,
            name,
            ttl,
            Some((expected_host_id, expected_endpoint, None)),
            require_running,
            true,
        )
    }

    /// New reviewed enrollment operations bind the Host trust-anchor pin as
    /// well as its ID and endpoint in the registry transaction itself.
    /// A pre-existing pending generation must be reviewed and canceled; do
    /// not overwrite it, even when another actor issued it after inspection.
    /// A new exact invitation always requires a live capability-marked Host
    /// epoch, regardless of the legacy require_running argument.
    pub fn invite_exact(
        &self,
        expected: &HostBinding,
        device_id: &str,
        name: &str,
        ttl: Duration,
        require_running: bool,
    ) -> Result<Invitation> {
        self.invite_inner(
            device_id,
            name,
            ttl,
            Some((
                &expected.host_id,
                expected.endpoint,
                Some(&expected.host_fingerprint),
            )),
            require_running,
            false,
        )
    }

    fn invite_inner(
        &self,
        device_id: &str,
        name: &str,
        ttl: Duration,
        expected: Option<(&str, SocketAddr, Option<&str>)>,
        require_running: bool,
        allow_replace_pending: bool,
    ) -> Result<Invitation> {
        if !id_valid(device_id)
            || !label_valid(name, 128)
            || ttl.as_secs() == 0
            || ttl.as_secs() > MAX_INVITE_SECONDS
        {
            return Err(Error::InvalidConfig);
        }
        let _lock = self.store.state_lock()?;
        let mut state = self.state()?;
        if let Some(expected) = expected {
            state.check_selected(expected)?;
        }
        if (require_running || !allow_replace_pending) && !self.running_locked(&state)? {
            return Err(Error::HostNotRunning);
        }
        self.require_registry_write_capability(&state)?;
        if state
            .cancelled
            .iter()
            .any(|receipt| receipt.claims.pending.device_id == device_id)
        {
            return Err(Error::AbandonedEnrollment);
        }
        if state.devices.iter().any(|d| d.id == device_id) {
            return Err(Error::AlreadyJoined);
        }
        if state.invited.iter().any(|pending| {
            pending.device_id == device_id
                && (!allow_replace_pending || !pending.manual_replaceable)
        }) {
            return Err(Error::PendingInvitation);
        }
        let issued = now()?;
        let expires_at = issued.checked_add(ttl.as_secs()).ok_or(Error::State)?;
        // Expiry denies new joins; it is not abandonment. Preserve other
        // devices' original generations for precise cancellation and recovery.
        state
            .invited
            .retain(|pending| pending.device_id != device_id);
        if state.devices.len() + state.invited.len() >= MAX_PEERS {
            return Err(Error::Capacity);
        }
        let secret = Zeroizing::new(tls::random_id()?);
        state.invited.push(Pending {
            manual_replaceable: allow_replace_pending,
            device_id: device_id.into(),
            name: name.into(),
            capability: Capability::ReadOnly,
            digest: tls::digest(secret.as_bytes()),
            issued_at: issued,
            expires_at,
        });
        let invitation = Invitation {
            version: VERSION,
            host_id: state.host_id.clone(),
            endpoint: state.endpoint,
            host_ca_der: state.keys.ca_cert.clone(),
            host_fingerprint: tls::cert_fingerprint(&state.keys.ca_cert)?,
            device_id: device_id.into(),
            expires_at,
            secret: secret.to_string(),
        };
        self.store.save(&state)?;
        Ok(invitation)
    }
    /// Revocation updates the registry used by EACH heartbeat while holding
    /// the same lock. Cancel a pending invitation even if enrollment never ran.
    pub fn revoke(&self, device_id: &str) -> Result<()> {
        if !id_valid(device_id) {
            return Err(Error::InvalidConfig);
        }
        let _lock = self.store.state_lock()?;
        let mut state = self.state()?;
        self.require_registry_write_capability(&state)?;
        if state
            .invited
            .iter()
            .any(|p| p.device_id == device_id && !p.manual_replaceable)
        {
            return Err(Error::PendingInvitation);
        }
        let before = state.invited.len();
        state.invited.retain(|i| i.device_id != device_id);
        let mut exists = state.invited.len() != before;
        if let Some(device) = state.devices.iter_mut().find(|d| d.id == device_id) {
            exists = true;
            device.revoked = true;
        }
        if !exists {
            return Err(Error::UnknownDevice);
        }
        self.store.save(&state)
    }
    /// Compare the displayed device identity and certificate fingerprint in
    /// the same registry transaction as revocation. A stale UI cannot revoke
    /// an unrelated credential or silently act on a substituted binding.
    pub fn revoke_bound(&self, device_id: &str, expected_fingerprint: &str) -> Result<()> {
        self.revoke_bound_inner(device_id, expected_fingerprint, None)
    }
    pub fn revoke_bound_at(
        &self,
        device_id: &str,
        expected_fingerprint: &str,
        expected_host_id: &str,
        expected_endpoint: SocketAddr,
    ) -> Result<()> {
        self.revoke_bound_inner(
            device_id,
            expected_fingerprint,
            Some((expected_host_id, expected_endpoint, None)),
        )
    }

    pub fn revoke_enrollment_bound(
        &self,
        expected: &HostBinding,
        device_id: &str,
        expected_fingerprint: &str,
    ) -> Result<()> {
        self.revoke_bound_inner(
            device_id,
            expected_fingerprint,
            Some((
                &expected.host_id,
                expected.endpoint,
                Some(&expected.host_fingerprint),
            )),
        )
    }

    fn revoke_bound_inner(
        &self,
        device_id: &str,
        expected_fingerprint: &str,
        expected: Option<(&str, SocketAddr, Option<&str>)>,
    ) -> Result<()> {
        if !id_valid(device_id) || !id_valid(expected_fingerprint) {
            return Err(Error::InvalidConfig);
        }
        let _lock = self.store.state_lock()?;
        let mut state = self.state()?;
        if let Some(expected) = expected {
            state.check_selected(expected)?;
        }
        self.require_registry_write_capability(&state)?;
        let device = state
            .devices
            .iter_mut()
            .find(|d| d.id == device_id)
            .ok_or(Error::UnknownDevice)?;
        if device.client_fingerprint != expected_fingerprint {
            return Err(Error::Unauthorized);
        }
        device.revoked = true;
        self.store.save(&state)
    }
    /// Read one exact peer and the live listener epoch in a single registry
    /// transaction. A stopped/replaced listener cannot lend its historical
    /// heartbeat to another dispatch. Before first join, a live invitation
    /// may provide a zero-revision, offline baseline; absence, expiry or
    /// revocation is not a baseline authorizing a heartbeat.
    pub fn heartbeat_checkpoint(
        &self,
        expected: &HostBinding,
        device_id: &str,
    ) -> Result<HeartbeatCheckpoint> {
        if !id_valid(device_id) {
            return Err(Error::InvalidConfig);
        }
        let _lock = self.store.state_lock()?;
        let state = self.state()?;
        state.check_exact(expected)?;
        if !self.running_locked(&state)? {
            return Err(Error::HostNotRunning);
        }
        let listener_epoch = state.epoch.clone().ok_or(Error::HostNotRunning)?;
        let observed = now()?;
        let (revision, client_fingerprint, last_seen, online) =
            if let Some(device) = state.devices.iter().find(|device| device.id == device_id) {
                if device.revoked {
                    return Err(Error::Revoked);
                }
                (
                    device.revision,
                    Some(device.client_fingerprint.clone()),
                    device.last_seen,
                    device.online_in(true, Some(&listener_epoch), observed),
                )
            } else {
                if state
                    .cancelled
                    .iter()
                    .any(|receipt| receipt.claims.pending.device_id == device_id)
                {
                    return Err(Error::AbandonedEnrollment);
                }
                let pending = state
                    .invited
                    .iter()
                    .find(|pending| pending.device_id == device_id)
                    .ok_or(Error::UnknownDevice)?;
                if observed < pending.issued_at || observed >= pending.expires_at {
                    return Err(Error::InviteRejected);
                }
                (0, None, None, false)
            };
        let checkpoint = HeartbeatCheckpoint {
            host: expected.clone(),
            device_id: device_id.into(),
            listener_epoch,
            receipt_capable: state.registry_write_capable(),
            revision,
            client_fingerprint,
            last_seen,
            online,
        };
        if !checkpoint.valid() {
            return Err(Error::State);
        }
        Ok(checkpoint)
    }

    /// A cached snapshot and host receive time remain visible when offline.
    /// Only a heartbeat in the current listener epoch can report online.
    pub fn overview(&self) -> Result<HostOverview> {
        let _lock = self.store.state_lock()?;
        let state = self.state()?;
        let running = self.running_locked(&state)?;
        let observed = now()?;
        let devices = state
            .devices
            .into_iter()
            .map(|d| {
                let online = d.online_in(running, state.epoch.as_deref(), observed);
                PeerDevice {
                    id: d.id,
                    name: d.name,
                    last_seen: d.last_seen,
                    online,
                    snapshot: if d.revoked {
                        None
                    } else {
                        d.snapshot.map(|mut snapshot| {
                            // Legacy persisted data may still contain optional
                            // local notes; never expose them in the read view.
                            snapshot.redact_display_fields();
                            snapshot
                        })
                    },
                    revoked: d.revoked,
                    client_fingerprint: d.client_fingerprint,
                    revision: d.revision,
                }
            })
            .collect();
        Ok(HostOverview {
            host_id: state.host_id,
            name: state.name,
            endpoint: state.endpoint,
            running,
            devices,
        })
    }
    // Caller must hold the registry lock. Host startup and graceful stop
    // replace/clear the epoch while holding that same lock. A crashed runner
    // releases its OS run lock, so its cached epoch does not prove liveness.
    /// Called only under the registry state lock. A running older process
    /// must never see a new serialization, even from a revoke or unrelated
    /// invitation. A stopped Host can be changed by its new local binary.
    fn require_registry_write_capability(&self, state: &HostState) -> Result<()> {
        if self.running_locked(state)? && !state.registry_write_capable() {
            return Err(Error::EnrollmentCapabilityUnavailable);
        }
        Ok(())
    }

    fn running_locked(&self, state: &HostState) -> Result<bool> {
        if state.epoch.is_none() {
            return Ok(false);
        }
        match self.store.lock("run.lock") {
            Ok(_guard) => Ok(false),
            Err(Error::Busy) => Ok(true),
            Err(e) => Err(e),
        }
    }
    /// Run until the caller explicitly requests stop. A bounded number of
    /// workers and absolute connection deadlines keep unauthenticated traffic
    /// from growing memory/threads unboundedly. No alternative bind/fallback.
    pub fn run(&self, stop: &AtomicBool) -> Result<()> {
        self.run_with_discovery(stop, false)
    }
    /// With an explicit private LAN bind and advertise=true, publish only a
    /// DNS-SD hint for this Host. By default no mDNS activity occurs.
    pub fn run_with_discovery(&self, stop: &AtomicBool, advertise: bool) -> Result<()> {
        self.run_inner(stop, advertise, None)
    }
    /// Compare the expected Host ID and endpoint after acquiring BOTH locks,
    /// before binding a socket or emitting any discovery announcement.
    pub fn run_bound(
        &self,
        stop: &AtomicBool,
        advertise: bool,
        expected_host_id: &str,
        expected_endpoint: SocketAddr,
    ) -> Result<()> {
        self.run_inner(stop, advertise, Some((expected_host_id, expected_endpoint)))
    }
    fn run_inner(
        &self,
        stop: &AtomicBool,
        advertise: bool,
        expected: Option<(&str, SocketAddr)>,
    ) -> Result<()> {
        let (_runner, listener, config, epoch, advertisement) = {
            // Serialize epoch replacement with overview: no prior-epoch peer
            // can appear online during the interval before new listener ready.
            let _lock = self.store.state_lock()?;
            let runner = self.store.lock("run.lock")?;
            let mut state = self.state()?;
            if let Some((id, endpoint)) = expected {
                state.check_binding(id, endpoint)?;
            }
            let listener = TcpListener::bind(state.endpoint)?;
            listener.set_nonblocking(true)?;
            let config = state.keys.config()?;
            let epoch = tls::random_id()?;
            let advertisement = if advertise {
                Some(crate::discovery::Advertisement::start(
                    &state.host_id,
                    state.endpoint,
                )?)
            } else {
                None
            };
            state.epoch = Some(epoch.clone());
            state.receipt_capability_epoch = Some(epoch.clone());
            state.registry_write_epoch = Some(epoch.clone());
            self.store.save(&state)?;
            (runner, listener, config, epoch, advertisement)
        };
        let mut workers: Vec<JoinHandle<()>> = Vec::with_capacity(WORKERS);
        let result = loop {
            if stop.load(Ordering::Acquire) {
                break Ok(());
            }
            if let Some(announce) = &advertisement {
                if let Err(e) = announce.check() {
                    break Err(e);
                }
            }
            let mut n = 0;
            while n < workers.len() {
                if workers[n].is_finished() {
                    let _ = workers.swap_remove(n).join();
                } else {
                    n += 1;
                }
            }
            if workers.len() >= WORKERS {
                thread::sleep(Duration::from_millis(20));
                continue;
            }
            match listener.accept() {
                Ok((socket, _)) => {
                    let host = self.clone();
                    let config = config.clone();
                    let epoch = epoch.clone();
                    match thread::Builder::new()
                        .name("peer-connection".into())
                        .spawn(move || {
                            // No request data, certificates, invitation, or error
                            // bodies are logged. An unauthenticated socket may fail.
                            let _ = host.connection(socket, config, &epoch);
                        }) {
                        Ok(worker) => workers.push(worker),
                        Err(e) => break Err(Error::Io(e)),
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20))
                }
                Err(e) => break Err(Error::Io(e)),
            }
        };
        // Stop issuing running-bound invitations before closing the
        // listener. The same registry transaction gates all new heartbeats.
        let shutdown = (|| -> Result<()> {
            let _lock = self.store.state_lock()?;
            let mut state = self.state()?;
            if state.epoch.as_deref() == Some(epoch.as_str()) {
                state.epoch = None;
                state.receipt_capability_epoch = None;
                state.registry_write_epoch = None;
                self.store.save(&state)?;
            }
            Ok(())
        })();
        drop(advertisement);
        drop(listener);
        for worker in workers {
            let _ = worker.join();
        }
        result.and(shutdown)
    }
    fn connection(
        &self,
        socket: TcpStream,
        config: Arc<rustls::ServerConfig>,
        epoch: &str,
    ) -> Result<()> {
        let mut stream = tls::accept(socket, config)?;
        let fingerprint = stream
            .conn
            .peer_certificates()
            .and_then(|chain| chain.first())
            .map(|cert| tls::digest(cert.as_ref()));
        let request: Request = receive(&mut stream)?;
        let result = self.handle(&request, fingerprint.as_deref(), epoch);
        let reply = result.unwrap_or_else(|e| Reply::Rejected {
            code: match e {
                Error::InvalidRequest | Error::InvalidConfig => Failure::InvalidRequest,
                Error::InviteRejected | Error::AlreadyJoined => Failure::InviteRejected,
                Error::Revoked => Failure::Revoked,
                Error::Unauthorized => Failure::Unauthorized,
                Error::Busy => Failure::Busy,
                _ => Failure::Persistence,
            },
        });
        send(&mut stream, &reply)
    }
    fn handle(&self, request: &Request, fingerprint: Option<&str>, epoch: &str) -> Result<Reply> {
        let _lock = self.store.state_lock()?;
        let mut state = self.state()?;
        if state.epoch.as_deref() != Some(epoch) {
            return Err(Error::Unauthorized);
        }
        match request {
            Request::Join {
                version,
                host_id,
                device_id,
                secret,
                csr,
            } => {
                if fingerprint.is_some()
                    || *version != VERSION
                    || !id_valid(device_id)
                    || !id_valid(secret)
                {
                    return Err(Error::InvalidRequest);
                }
                if host_id != &state.host_id {
                    return Ok(Reply::Rejected {
                        code: Failure::WrongHost,
                    });
                }
                if state.devices.len() >= MAX_PEERS
                    || state.devices.iter().any(|d| &d.id == device_id)
                    || state
                        .cancelled
                        .iter()
                        .any(|receipt| &receipt.claims.pending.device_id == device_id)
                {
                    return Err(Error::InviteRejected);
                }
                let received = now()?;
                let digest = tls::digest(secret.as_bytes());
                let idx = state
                    .invited
                    .iter()
                    .position(|i| {
                        &i.device_id == device_id
                            && i.issued_at <= received
                            && i.expires_at > received
                            && bool::from(i.digest.as_bytes().ct_eq(digest.as_bytes()))
                    })
                    .ok_or(Error::InviteRejected)?;
                // Invalid CSRs can't consume a valid invitation; issuing the
                // certificate and consuming that invitation commit together.
                let client_cert_der = state.keys.sign_client(device_id, csr)?;
                let client_fingerprint = tls::cert_fingerprint(&client_cert_der)?;
                let invite = state.invited.swap_remove(idx);
                state.devices.push(Device {
                    id: device_id.clone(),
                    name: invite.name,
                    capability: invite.capability,
                    client_fingerprint: client_fingerprint.clone(),
                    revoked: false,
                    snapshot: None,
                    last_seen: None,
                    epoch: None,
                    revision: 0,
                    issued_enrollment: Some(IssuedEnrollment {
                        generation: generation(&invite.digest),
                        client_cert_der: client_cert_der.clone(),
                    }),
                    abandonment_receipt: None,
                });
                self.store.save(&state)?;
                Ok(Reply::Joined {
                    receipt: JoinReceipt {
                        host_id: state.host_id,
                        device_id: device_id.clone(),
                        client_fingerprint,
                    },
                    client_cert_der,
                })
            }
            Request::Heartbeat {
                version,
                host_id,
                device_id,
                snapshot,
            } => {
                if *version != VERSION || !id_valid(device_id) {
                    return Err(Error::InvalidRequest);
                }
                if host_id != &state.host_id {
                    return Ok(Reply::Rejected {
                        code: Failure::WrongHost,
                    });
                }
                let cert = fingerprint.ok_or(Error::Unauthorized)?;
                let device = state
                    .devices
                    .iter_mut()
                    .find(|d| &d.id == device_id && d.client_fingerprint == cert)
                    .ok_or(Error::Unauthorized)?;
                if device.revoked {
                    return Err(Error::Revoked);
                }
                snapshot.validate()?;
                let mut display = snapshot.clone();
                display.redact_display_fields();
                display.validate()?;
                // Preserve legacy decoding/validation and the authenticated
                // heartbeat, but no longer retain its free-form project notes.
                device.snapshot = Some(display);
                let received_at = now()?;
                device.last_seen = Some(received_at);
                device.epoch = Some(epoch.into());
                device.revision = device.revision.checked_add(1).ok_or(Error::State)?;
                let revision = device.revision;
                self.store.save(&state)?;
                Ok(Reply::Heartbeat {
                    receipt: HeartbeatReceipt {
                        host_id: host_id.clone(),
                        device_id: device_id.clone(),
                        client_fingerprint: cert.into(),
                        received_at,
                        revision,
                    },
                })
            }
        }
    }
}

#[cfg(test)]
mod enrollment_tests;
