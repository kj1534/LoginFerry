use crate::{
    enrollment::{
        AbandonmentDisposition, AbandonmentReceipt, AgentEnrollmentInspection, HostBinding,
        PeerIdentityRotationReceipt, PendingEnrollment, PublicEnrollmentReceipt,
        ScopedAgentEnrollmentInspection,
    },
    now,
    store::Store,
    tls,
    wire::*,
    Error, Result,
};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroize;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    host_id: String,
    endpoint: SocketAddr,
    host_ca_der: String,
    host_fingerprint: String,
    client_cert_der: String,
    client_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generation: Option<String>,
    /// A restored local certificate is not proof that the Host still
    /// accepts it. Clear this marker only after a matching mTLS heartbeat.
    #[serde(default)]
    host_verification_pending: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentState {
    version: u16,
    device_id: String,
    key: String,
    enrollment: Option<Enrollment>,
    // Persist before sending enrollment. No invitation secret is retained.
    // A killed process or lost reply cannot cause an automatic replay.
    joining_host: Option<String>,
    // Older states have only joining_host. Preserve that diagnostic as
    // LegacyJoining without inferring the original endpoint or CA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    joining_evidence: Option<PendingEnrollment>,
    /// Durable historical provenance of the latest explicit peer-only
    /// identity rotation; committed alongside the new random id/key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rotation: Option<PeerIdentityRotationReceipt>,
}
impl Drop for AgentState {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}
impl AgentState {
    fn fresh() -> Result<Self> {
        Ok(Self {
            version: VERSION,
            device_id: tls::random_id()?,
            key: tls::agent_key()?,
            enrollment: None,
            joining_host: None,
            joining_evidence: None,
            rotation: None,
        })
    }

    fn binding(&self) -> Result<AgentBinding> {
        if self.joining_host.is_some() {
            return Err(Error::EnrollmentUncertain);
        }
        let enrolled = self.enrollment.as_ref().ok_or(Error::NotInitialized)?;
        Ok(AgentBinding {
            device_id: self.device_id.clone(),
            host_id: enrolled.host_id.clone(),
            endpoint: enrolled.endpoint,
            host_fingerprint: enrolled.host_fingerprint.clone(),
            client_fingerprint: enrolled.client_fingerprint.clone(),
        })
    }

    fn inspection(&self) -> Result<AgentEnrollmentInspection> {
        if self.enrollment.is_some() {
            // An old, expired certificate remains a historical enrollment,
            // not an online or currently authorized claim. Check exact key
            // ownership but defer liveness to the authenticated heartbeat.
            let enrolled = self.enrollment.as_ref().ok_or(Error::State)?;
            tls::verify_client_key(&enrolled.client_cert_der, &self.key)?;
            return Ok(AgentEnrollmentInspection::Joined {
                binding: self.binding()?,
                generation: enrolled.generation.clone(),
                host_verification_pending: enrolled.host_verification_pending,
            });
        }
        match (&self.joining_host, &self.joining_evidence) {
            (Some(_), Some(pending)) => Ok(AgentEnrollmentInspection::Joining {
                pending: pending.clone(),
            }),
            (Some(host_id), None) => Ok(AgentEnrollmentInspection::LegacyJoining {
                device_id: self.device_id.clone(),
                host_id: host_id.clone(),
            }),
            (None, None) => Ok(AgentEnrollmentInspection::Ready {
                device_id: self.device_id.clone(),
                rotation: self.rotation.clone(),
            }),
            (None, Some(_)) => Err(Error::State),
        }
    }

    fn validate(&self) -> Result<()> {
        if self.version != VERSION
            || !id_valid(&self.device_id)
            || tls::verify_agent_key(&self.key).is_err()
            || self.joining_host.as_ref().is_some_and(|h| !id_valid(h))
            || self.rotation.as_ref().is_some_and(|rotation| {
                !rotation.valid() || rotation.new_device_id != self.device_id
            })
            || self.joining_evidence.as_ref().is_some_and(|pending| {
                !pending.valid()
                    || pending.device_id != self.device_id
                    || self.joining_host.as_deref() != Some(pending.host.host_id.as_str())
            })
        {
            return Err(Error::State);
        }
        if let Some(e) = &self.enrollment {
            if self.joining_host.is_some()
                || !id_valid(&e.host_id)
                || !bind_valid(e.endpoint)
                || e.endpoint.port() == 0
                || tls::cert_fingerprint(&e.host_ca_der)? != e.host_fingerprint
                || tls::cert_fingerprint(&e.client_cert_der)? != e.client_fingerprint
                || e.generation.as_deref().is_some_and(|id| !id_valid(id))
                || (e.host_verification_pending && e.generation.is_none())
            {
                return Err(Error::State);
            }
        }
        Ok(())
    }
}

/// Non-secret exact enrollment binding for explicitly confirmed poll/run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentBinding {
    pub device_id: String,
    pub host_id: String,
    pub endpoint: SocketAddr,
    pub host_fingerprint: String,
    pub client_fingerprint: String,
}

/// One local, explicitly initialized Agent identity per private data directory
/// and OS user. This identity is independent of IP, hostname and account alias.
#[derive(Clone)]
pub struct Agent {
    store: Store,
}
impl Agent {
    pub fn init(root: &Path) -> Result<Self> {
        let agent = Self {
            store: Store::create(root)?,
        };
        let _lock = agent.store.state_lock()?;
        if let Some(existing) = agent.store.load::<AgentState>()? {
            existing.validate()?;
            return Ok(agent);
        }
        agent.store.save(&AgentState::fresh()?)?;
        Ok(agent)
    }

    /// Initialize the exact reviewed root, without replacing an identity
    /// or interpreting an existing empty/invalid directory as uninitialized.
    pub fn init_exact(root: &Path, expected_scope: &str) -> Result<Self> {
        if !id_valid(expected_scope) {
            return Err(Error::InvalidConfig);
        }
        let (store, created) = match Store::open(root) {
            Ok(store) => (store, false),
            Err(Error::NotInitialized) => {
                if Store::absent_scope_id(root)? != expected_scope {
                    return Err(Error::Unauthorized);
                }
                (Store::create_exclusive_exact(root, expected_scope)?, true)
            }
            Err(error) => return Err(error),
        };
        let agent = Self { store };
        let _lock = agent.store.state_lock()?;
        if agent.store.scope_id()? != expected_scope {
            return Err(Error::Unauthorized);
        }
        match (created, agent.store.load::<AgentState>()?) {
            (false, Some(existing)) => {
                existing.validate()?;
                return Err(Error::AlreadyInitialized);
            }
            (false, None) => return Err(Error::State),
            (true, Some(_)) => return Err(Error::AlreadyInitialized),
            (true, None) => agent.store.save(&AgentState::fresh()?)?,
        }
        Ok(agent)
    }

    pub fn open(root: &Path) -> Result<Self> {
        let agent = Self {
            store: Store::open(root)?,
        };
        let _lock = agent.store.state_lock()?;
        agent.state()?;
        Ok(agent)
    }
    fn state(&self) -> Result<AgentState> {
        let state = self
            .store
            .load::<AgentState>()?
            .ok_or(Error::NotInitialized)?;
        state.validate()?;
        Ok(state)
    }
    pub fn identity(&self) -> Result<String> {
        let _lock = self.store.state_lock()?;
        Ok(self.state()?.device_id.clone())
    }
    /// Current enrollment IDs, endpoint and certificate fingerprints only.
    pub fn binding(&self) -> Result<AgentBinding> {
        let _lock = self.store.state_lock()?;
        self.state()?.binding()
    }
    /// Inspect the selected private peer root without creating an identity.
    /// Only a genuinely missing root is Uninitialized; a missing state in an
    /// existing root or an unsafe/invalid store remains an error.
    pub fn inspect(root: &Path) -> Result<AgentEnrollmentInspection> {
        Ok(Self::inspect_scoped(root)?.inspection)
    }

    pub fn inspect_scoped(root: &Path) -> Result<ScopedAgentEnrollmentInspection> {
        let store = match Store::open(root) {
            Ok(store) => store,
            Err(Error::NotInitialized) => {
                return Ok(ScopedAgentEnrollmentInspection {
                    scope_id: Store::absent_scope_id(root)?,
                    inspection: AgentEnrollmentInspection::Uninitialized,
                })
            }
            Err(error) => return Err(error),
        };
        let agent = Self { store };
        let _lock = agent.store.state_lock()?;
        let inspection = agent
            .state()
            .and_then(|state| state.inspection())
            .map_err(|error| match error {
                Error::NotInitialized => Error::State,
                other => other,
            })?;
        Ok(ScopedAgentEnrollmentInspection {
            scope_id: agent.store.scope_id()?,
            inspection,
        })
    }

    pub fn scope_id(&self) -> Result<String> {
        self.store.scope_id()
    }

    pub fn inspection(&self) -> Result<AgentEnrollmentInspection> {
        let _lock = self.store.state_lock()?;
        self.state()?.inspection()
    }

    /// Recover only the already-issued PUBLIC certificate for the original
    /// durable pending generation. The caller must obtain this exact fresh
    /// receipt from the original Host registry via a trusted path. This does
    /// not check remote liveness or grant a new capability; only a subsequent
    /// authenticated, matching Host heartbeat confirms a current connection.
    pub fn resume_pending_exact(
        &self,
        expected_scope: &str,
        receipt: &PublicEnrollmentReceipt,
    ) -> Result<JoinReceipt> {
        self.resume_with_clock(expected_scope, receipt, now)
    }

    fn resume_with_clock(
        &self,
        expected_scope: &str,
        receipt: &PublicEnrollmentReceipt,
        clock: impl FnOnce() -> Result<u64>,
    ) -> Result<JoinReceipt> {
        let _runner = self.store.lock("run.lock")?;
        let _lock = self.store.state_lock()?;
        if !id_valid(expected_scope) || self.store.scope_id()? != expected_scope {
            return Err(Error::Unauthorized);
        }
        let mut state = self.state()?;
        tls::verify_client_key(&receipt.client_cert_der, &state.key)?;
        let joined = JoinReceipt {
            host_id: receipt.binding.host_id.clone(),
            device_id: receipt.binding.device_id.clone(),
            client_fingerprint: receipt.binding.client_fingerprint.clone(),
        };
        if let Some(enrolled) = &state.enrollment {
            // Recovery's own stdout may be lost after commit. Read back
            // exact local state rather than replacing it or enrolling again.
            if state.binding()? == receipt.binding
                && enrolled.generation.as_deref() == Some(receipt.generation.as_str())
                && enrolled.host_ca_der == receipt.host_ca_der
                && enrolled.client_cert_der == receipt.client_cert_der
            {
                receipt.validate_at(clock()?)?;
                return Ok(joined);
            }
            return Err(Error::Unauthorized);
        }
        let pending = state
            .joining_evidence
            .as_ref()
            .ok_or(Error::EnrollmentReceiptUnavailable)?;
        if state.device_id != receipt.binding.device_id
            || pending.device_id != receipt.binding.device_id
            || pending.host != receipt.host()
            || pending.generation != receipt.generation
        {
            return Err(Error::Unauthorized);
        }
        receipt.validate_at(clock()?)?;
        state.enrollment = Some(Enrollment {
            host_id: receipt.binding.host_id.clone(),
            endpoint: receipt.binding.endpoint,
            host_ca_der: receipt.host_ca_der.clone(),
            host_fingerprint: receipt.binding.host_fingerprint.clone(),
            client_cert_der: receipt.client_cert_der.clone(),
            client_fingerprint: receipt.binding.client_fingerprint.clone(),
            generation: Some(receipt.generation.clone()),
            host_verification_pending: true,
        });
        state.joining_host = None;
        state.joining_evidence = None;
        self.store.save(&state)?;
        Ok(joined)
    }

    #[cfg(test)]
    pub(crate) fn resume_pending(&self, receipt: &PublicEnrollmentReceipt) -> Result<JoinReceipt> {
        self.resume_pending_exact(&self.scope_id()?, receipt)
    }

    /// Explicitly abandon a failed *bound* join only with the exact signed
    /// proof of cancellation or revocation from the originally pinned Host.
    /// The old peer identity is never reused. Provider state is untouched.
    #[cfg(test)]
    pub(crate) fn rotate_abandoned_pending(
        &self,
        expected: &PendingEnrollment,
        receipt: &AbandonmentReceipt,
    ) -> Result<PeerIdentityRotationReceipt> {
        self.rotate_abandoned_pending_exact(&self.scope_id()?, expected, receipt)
    }

    pub fn rotate_abandoned_pending_exact(
        &self,
        expected_scope: &str,
        expected: &PendingEnrollment,
        receipt: &AbandonmentReceipt,
    ) -> Result<PeerIdentityRotationReceipt> {
        if !id_valid(expected_scope) {
            return Err(Error::InvalidConfig);
        }
        self.rotate_identity(expected, receipt, expected_scope, false)
    }

    /// An invitation can be cancelled before it was delivered to an exact
    /// still-Ready local Agent. This is a separate, user-approved reset, NOT
    /// an inference that this Agent ever joined/pinned a Host. The caller
    /// explicitly selects the trusted original Host, exact signed Cancelled
    /// generation, and local reviewed scope. Revoked proofs are not valid
    /// for this unbound Ready branch, and legacy uncertain markers cannot
    /// use it to bypass their missing local trust evidence.
    pub fn rotate_cancelled_ready(
        &self,
        expected_scope: &str,
        expected: &PendingEnrollment,
        receipt: &AbandonmentReceipt,
    ) -> Result<PeerIdentityRotationReceipt> {
        if !id_valid(expected_scope) {
            return Err(Error::InvalidConfig);
        }
        self.rotate_identity(expected, receipt, expected_scope, true)
    }

    fn rotate_identity(
        &self,
        expected: &PendingEnrollment,
        receipt: &AbandonmentReceipt,
        expected_scope: &str,
        cancelled_ready: bool,
    ) -> Result<PeerIdentityRotationReceipt> {
        if !expected.valid()
            || receipt.claims.pending != *expected
            || (cancelled_ready && receipt.claims.disposition != AbandonmentDisposition::Cancelled)
        {
            return Err(Error::Unauthorized);
        }
        let proof_id = receipt.proof_id()?;
        let _runner = self.store.lock("run.lock")?;
        let _lock = self.store.state_lock()?;
        let mut state = self.state()?;
        if self.store.scope_id()? != expected_scope {
            return Err(Error::Unauthorized);
        }
        if state.enrollment.is_some() {
            return Err(Error::Unauthorized);
        }
        if state.joining_host.is_none() {
            // Lost rotation stdout: exact already-verified signed artifact
            // reads back the stored provenance, even after proof expiry.
            // Nothing rotates again and no new invitation is sent.
            if let Some(previous) = &state.rotation {
                if previous.original_pending == *expected
                    && previous.proof_id == proof_id
                    && previous.disposition == receipt.claims.disposition
                    && previous.new_device_id == state.device_id
                {
                    return Ok(previous.clone());
                }
            }
        }
        let exact_local = if cancelled_ready {
            state.joining_host.is_none()
                && state.joining_evidence.is_none()
                && state.device_id == expected.device_id
        } else {
            state.joining_evidence.as_ref() == Some(expected)
        };
        if !exact_local {
            return Err(Error::Unauthorized);
        }
        // New mutation only: the short-lived Host signature must validate.
        receipt.validate()?;
        let device_id = tls::random_id()?;
        if device_id == state.device_id {
            return Err(Error::State);
        }
        let key = tls::agent_key()?;
        let rotation = PeerIdentityRotationReceipt {
            original_pending: expected.clone(),
            new_device_id: device_id.clone(),
            disposition: receipt.claims.disposition.clone(),
            proof_id,
            rotated_at: now()?,
        };
        state.key.zeroize();
        state.key = key;
        state.device_id = device_id;
        state.joining_host = None;
        state.joining_evidence = None;
        state.rotation = Some(rotation.clone());
        self.store.save(&state)?;
        Ok(rotation)
    }

    /// Explicit unauthenticated LAN discovery. Does not initialize or enroll.
    pub fn discover(timeout: Duration) -> Result<Vec<crate::DiscoveredHost>> {
        crate::discover(timeout)
    }
    /// The invitation must arrive by an authenticated out-of-band mechanism
    /// (e.g. user-pasted bundle or previously trusted SSH stdin), never from a
    /// discovered unauthenticated LAN service.
    pub fn join(&self, invitation: &Invitation) -> Result<JoinReceipt> {
        self.join_inner(invitation, None)
    }

    pub fn join_exact(
        &self,
        expected_scope: &str,
        expected_device_id: &str,
        invitation: &Invitation,
    ) -> Result<JoinReceipt> {
        if !id_valid(expected_scope) || !id_valid(expected_device_id) {
            return Err(Error::InvalidConfig);
        }
        self.join_inner(invitation, Some((expected_scope, expected_device_id)))
    }

    fn join_inner(
        &self,
        invitation: &Invitation,
        expected: Option<(&str, &str)>,
    ) -> Result<JoinReceipt> {
        let _runner = self.store.lock("run.lock")?;
        let _lock = self.store.state_lock()?;
        let mut state = self.state()?;
        if let Some((scope, device)) = expected {
            if self.store.scope_id()? != scope || state.device_id != device {
                return Err(Error::Unauthorized);
            }
        }
        if state.enrollment.is_some() {
            return Err(Error::AlreadyJoined);
        }
        if state.joining_host.is_some() {
            return Err(Error::EnrollmentUncertain);
        }
        if invitation.version != VERSION
            || !id_valid(&invitation.host_id)
            || !id_valid(&invitation.device_id)
            || !id_valid(&invitation.secret)
            || invitation.device_id != state.device_id
            || invitation.expires_at <= now()?
            || !bind_valid(invitation.endpoint)
            || invitation.endpoint.port() == 0
            || tls::cert_fingerprint(&invitation.host_ca_der)? != invitation.host_fingerprint
        {
            return Err(Error::InviteRejected);
        }
        let config = tls::client_config(&invitation.host_ca_der, None)?;
        let request = Request::Join {
            version: VERSION,
            host_id: invitation.host_id.clone(),
            device_id: state.device_id.clone(),
            secret: invitation.secret.clone(),
            csr: tls::csr(&state.device_id, &state.key)?,
        };
        // Authenticate Host before recording intent/sending the invitation.
        let mut stream = tls::connect(invitation.endpoint, config)?;
        state.joining_host = Some(invitation.host_id.clone());
        let pending = PendingEnrollment {
            device_id: state.device_id.clone(),
            host: HostBinding {
                host_id: invitation.host_id.clone(),
                endpoint: invitation.endpoint,
                host_fingerprint: invitation.host_fingerprint.clone(),
            },
            generation: invitation.enrollment_generation(),
        };
        state.joining_evidence = Some(pending.clone());
        self.store.save(&state)?;
        // Anything after dispatch without an exact authenticated result is
        // uncertain. Preserve marker, never send the invite again implicitly.
        send(&mut stream, &request).map_err(|_| Error::EnrollmentUncertain)?;
        let reply: Reply = receive(&mut stream).map_err(|_| Error::EnrollmentUncertain)?;
        match reply {
            Reply::Joined {
                receipt,
                client_cert_der,
            } => {
                if receipt.host_id != invitation.host_id
                    || receipt.device_id != state.device_id
                    || !id_valid(&receipt.client_fingerprint)
                    || tls::cert_fingerprint(&client_cert_der).ok().as_deref()
                        != Some(&receipt.client_fingerprint)
                    || tls::verify_client_certificate(&invitation.host_ca_der, &client_cert_der)
                        .is_err()
                    || tls::verify_client_key(&client_cert_der, &state.key).is_err()
                {
                    return Err(Error::EnrollmentUncertain);
                }
                state.enrollment = Some(Enrollment {
                    host_id: invitation.host_id.clone(),
                    endpoint: invitation.endpoint,
                    host_ca_der: invitation.host_ca_der.clone(),
                    host_fingerprint: invitation.host_fingerprint.clone(),
                    client_cert_der,
                    client_fingerprint: receipt.client_fingerprint.clone(),
                    generation: Some(pending.generation),
                    host_verification_pending: false,
                });
                state.joining_host = None;
                state.joining_evidence = None;
                self.store
                    .save(&state)
                    .map_err(|_| Error::EnrollmentUncertain)?;
                Ok(receipt)
            }
            Reply::Rejected { code } if code != Failure::Persistence => {
                // These replies are produced before any state commit.
                state.joining_host = None;
                state.joining_evidence = None;
                self.store
                    .save(&state)
                    .map_err(|_| Error::EnrollmentUncertain)?;
                Err(rejection(code))
            }
            _ => Err(Error::EnrollmentUncertain),
        }
    }
    /// Push exactly one current, validated read-only projection to the pinned
    /// Host. No connection or state failure falls back to a local device.
    pub fn poll(&self, snapshot: AgentSnapshot) -> Result<HeartbeatReceipt> {
        let _runner = self.store.lock("run.lock")?;
        self.poll_inner(snapshot, None, None)
    }
    /// The expected enrollment is compared under state lock before ANY
    /// network I/O. A replacement must not acquire permission to receive this
    /// Agent's roster just because the process is already running.
    pub fn poll_bound(
        &self,
        expected: &AgentBinding,
        snapshot: AgentSnapshot,
    ) -> Result<HeartbeatReceipt> {
        let _runner = self.store.lock("run.lock").map_err(binding_error)?;
        self.poll_inner(snapshot, Some(expected), None)
    }

    pub fn poll_bound_exact(
        &self,
        expected_scope: &str,
        expected: &AgentBinding,
        snapshot: AgentSnapshot,
    ) -> Result<HeartbeatReceipt> {
        if !id_valid(expected_scope) {
            return Err(Error::InvalidConfig);
        }
        let _runner = self.store.lock("run.lock").map_err(binding_error)?;
        self.poll_inner(snapshot, Some(expected), Some(expected_scope))
    }
    fn poll_inner(
        &self,
        snapshot: AgentSnapshot,
        expected: Option<&AgentBinding>,
        expected_scope: Option<&str>,
    ) -> Result<HeartbeatReceipt> {
        snapshot.validate()?;
        let _lock = self.store.state_lock().map_err(|e| {
            if expected.is_some() {
                binding_error(e)
            } else {
                e
            }
        })?;
        let mut state = self.state().map_err(|e| {
            if expected.is_some() {
                binding_error(e)
            } else {
                e
            }
        })?;
        if let Some(scope) = expected_scope {
            if self.store.scope_id()? != scope {
                return Err(Error::Unauthorized);
            }
        }
        if let Some(expected) = expected {
            if state.binding().ok().as_ref() != Some(expected) {
                return Err(Error::Unauthorized);
            }
        }
        if state.joining_host.is_some() {
            return Err(Error::EnrollmentUncertain);
        }
        let enrolled = state.enrollment.as_ref().ok_or(Error::NotInitialized)?;
        let config = tls::client_config(
            &enrolled.host_ca_der,
            Some((&enrolled.client_cert_der, &state.key)),
        )?;
        let mut stream = tls::connect(enrolled.endpoint, config)?;
        let request = Request::Heartbeat {
            version: VERSION,
            host_id: enrolled.host_id.clone(),
            device_id: state.device_id.clone(),
            snapshot,
        };
        send(&mut stream, &request).map_err(|_| Error::HeartbeatUncertain)?;
        let reply: Reply = receive(&mut stream).map_err(|_| Error::HeartbeatUncertain)?;
        match reply {
            Reply::Heartbeat { receipt }
                if receipt.host_id == enrolled.host_id
                    && receipt.device_id == state.device_id
                    && receipt.client_fingerprint == enrolled.client_fingerprint
                    && receipt.revision > 0
                    && receipt.received_at > 0 =>
            {
                if enrolled.host_verification_pending {
                    state
                        .enrollment
                        .as_mut()
                        .ok_or(Error::State)?
                        .host_verification_pending = false;
                    self.store
                        .save(&state)
                        .map_err(|_| Error::HeartbeatUncertain)?;
                }
                Ok(receipt)
            }
            Reply::Rejected {
                code: Failure::Persistence,
            } => Err(Error::HeartbeatUncertain),
            Reply::Rejected { code } => Err(rejection(code)),
            _ => Err(Error::HeartbeatUncertain),
        }
    }
    /// Periodic read-only status, refreshed via the caller's local projection.
    /// Transient connectivity/busy errors only retry the same enrolled Host
    /// and never rerun join. Revocation, TLS verification, config and snapshot
    /// errors stop and require explicit operator attention.
    pub fn run<F>(&self, interval: Duration, stop: &AtomicBool, snapshot: F) -> Result<()>
    where
        F: FnMut() -> Result<AgentSnapshot>,
    {
        let _runner = self.store.lock("run.lock")?;
        let expected = self.binding()?;
        self.run_inner(&expected, interval, stop, snapshot)
    }
    pub fn run_bound<F>(
        &self,
        expected: &AgentBinding,
        interval: Duration,
        stop: &AtomicBool,
        snapshot: F,
    ) -> Result<()>
    where
        F: FnMut() -> Result<AgentSnapshot>,
    {
        let _runner = self.store.lock("run.lock").map_err(binding_error)?;
        self.run_inner(expected, interval, stop, snapshot)
    }
    fn run_inner<F>(
        &self,
        expected: &AgentBinding,
        interval: Duration,
        stop: &AtomicBool,
        mut snapshot: F,
    ) -> Result<()>
    where
        F: FnMut() -> Result<AgentSnapshot>,
    {
        if !(Duration::from_secs(1)..=Duration::from_secs(30)).contains(&interval) {
            return Err(Error::InvalidConfig);
        }
        if self.binding().map_err(binding_error)? != *expected {
            return Err(Error::Unauthorized);
        }
        while !stop.load(Ordering::Acquire) {
            match self.poll_inner(snapshot()?, Some(expected), None) {
                Ok(_) | Err(Error::Io(_) | Error::Busy | Error::HeartbeatUncertain) => {}
                Err(e) => return Err(e),
            }
            let next = Instant::now() + interval;
            while !stop.load(Ordering::Acquire) {
                let Some(remaining) = next.checked_duration_since(Instant::now()) else {
                    break;
                };
                thread::sleep(remaining.min(Duration::from_millis(100)));
            }
        }
        Ok(())
    }
}
// An already-confirmed local enrollment that disappears or becomes
// unreadable is not the same as an offline network. Stop instead of polling
// again against a new state/Host. Busy alone can safely retry the same CAS.
fn binding_error(error: Error) -> Error {
    match error {
        Error::Busy => Error::Busy,
        _ => Error::Unauthorized,
    }
}
fn rejection(code: Failure) -> Error {
    match code {
        Failure::InvalidRequest => Error::InvalidRequest,
        Failure::WrongHost | Failure::Unauthorized => Error::Unauthorized,
        Failure::InviteRejected => Error::InviteRejected,
        Failure::Revoked => Error::Revoked,
        Failure::Busy => Error::Busy,
        Failure::Persistence => Error::State,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        tests::{h, invite, snap, Running},
        HostEnrollmentState,
    };
    use std::sync::Arc;

    // A synthetic on-disk marker equivalent to the pre-dispatch save.
    // No listener, sockets, provider files, SSH or external identities.
    fn offline_pending(
        agent: &Agent,
        keys: &tls::HostKeys,
    ) -> (PendingEnrollment, PublicEnrollmentReceipt) {
        let _lock = agent.store.state_lock().unwrap();
        let mut state = agent.state().unwrap();
        let pending = PendingEnrollment {
            device_id: state.device_id.clone(),
            host: HostBinding {
                host_id: tls::random_id().unwrap(),
                endpoint: "127.0.0.1:34177".parse().unwrap(),
                host_fingerprint: tls::cert_fingerprint(&keys.ca_cert).unwrap(),
            },
            generation: tls::random_id().unwrap(),
        };
        let cert = keys
            .sign_client(
                &pending.device_id,
                &tls::csr(&pending.device_id, &state.key).unwrap(),
            )
            .unwrap();
        let binding = AgentBinding {
            device_id: pending.device_id.clone(),
            host_id: pending.host.host_id.clone(),
            endpoint: pending.host.endpoint,
            host_fingerprint: pending.host.host_fingerprint.clone(),
            client_fingerprint: tls::cert_fingerprint(&cert).unwrap(),
        };
        let export =
            PublicEnrollmentReceipt::attest(keys, binding, pending.generation.clone(), cert)
                .unwrap();
        state.joining_host = Some(pending.host.host_id.clone());
        state.joining_evidence = Some(pending.clone());
        agent.store.save(&state).unwrap();
        (pending, export)
    }

    #[test]
    fn offline_recovery_requires_signed_exact_export_and_scope_and_stays_unconfirmed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("agent");
        let agent = Agent::init(&root).unwrap();
        let scope = agent.scope_id().unwrap();
        let keys = tls::HostKeys::generate(&tls::random_id().unwrap()).unwrap();
        let (pending, export) = offline_pending(&agent, &keys);
        let original = std::fs::read(root.join("state")).unwrap();
        assert!(agent
            .resume_pending_exact(&tls::random_id().unwrap(), &export)
            .is_err());
        let exported = export.exported_at;
        assert!(matches!(
            agent.resume_with_clock(&scope, &export, || Ok(exported - 1)),
            Err(Error::ReceiptNotYetValid)
        ));
        assert!(matches!(
            agent.resume_with_clock(&scope, &export, || Ok(exported + 600)),
            Err(Error::ReceiptExpired)
        ));
        assert!(export.validate_at(exported + 599).is_ok());
        assert!(original == std::fs::read(root.join("state")).unwrap());
        let mut changed = export.clone();
        changed.generation = tls::random_id().unwrap();
        assert!(changed.validate().is_err());
        changed = export.clone();
        changed.binding.endpoint.set_port(34178);
        assert!(changed.validate().is_err());
        changed = export.clone();
        changed.binding.host_id = tls::random_id().unwrap();
        assert!(changed.validate().is_err());
        changed = export.clone();
        changed.exported_at -= 1;
        assert!(changed.validate().is_err());
        let mut unsigned = serde_json::to_value(&export).unwrap();
        unsigned.as_object_mut().unwrap().remove("signature");
        assert!(serde_json::from_value::<PublicEnrollmentReceipt>(unsigned).is_err());
        let other = tls::HostKeys::generate(&tls::random_id().unwrap()).unwrap();
        let wrong_signer = PublicEnrollmentReceipt::attest(
            &other,
            export.binding.clone(),
            pending.generation.clone(),
            export.client_cert_der.clone(),
        )
        .unwrap();
        assert!(agent.resume_pending_exact(&scope, &wrong_signer).is_err());
        assert!(original == std::fs::read(root.join("state")).unwrap());
        agent
            .resume_with_clock(&scope, &export, || Ok(exported))
            .unwrap();
        let committed = std::fs::read(root.join("state")).unwrap();
        let reopened = Agent::open(&root).unwrap();
        reopened.resume_pending_exact(&scope, &export).unwrap();
        assert!(committed == std::fs::read(root.join("state")).unwrap());
        assert!(
            matches!(reopened.inspection().unwrap(), AgentEnrollmentInspection::Joined { host_verification_pending: true, generation: Some(g), .. } if g == pending.generation)
        );
    }

    #[test]
    fn offline_cancellation_exact_receipt_rotates_once_without_invitation() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("agent");
        let agent = Agent::init(&root).unwrap();
        let scope = agent.scope_id().unwrap();
        let keys = tls::HostKeys::generate(&tls::random_id().unwrap()).unwrap();
        let (pending, _) = offline_pending(&agent, &keys);
        let claims =
            crate::AbandonmentClaims::new(pending.clone(), AbandonmentDisposition::Cancelled)
                .unwrap();
        let (host_ca_der, host_server_cert_der, signature) =
            keys.sign_host_proof(&claims.payload().unwrap()).unwrap();
        let proof = AbandonmentReceipt {
            claims,
            host_ca_der,
            host_server_cert_der,
            signature,
        };
        assert!(matches!(
            proof.validate_at(proof.claims.issued_at - 1),
            Err(Error::ReceiptNotYetValid)
        ));
        assert!(matches!(
            proof.validate_at(proof.claims.expires_at),
            Err(Error::ReceiptExpired)
        ));
        assert!(proof.validate_at(proof.claims.issued_at).is_ok());
        let original = std::fs::read(root.join("state")).unwrap();
        assert!(agent
            .rotate_abandoned_pending_exact(&tls::random_id().unwrap(), &pending, &proof)
            .is_err());
        let mut wrong = proof.clone();
        wrong.claims.pending.generation = tls::random_id().unwrap();
        assert!(agent
            .rotate_abandoned_pending_exact(&scope, &pending, &wrong)
            .is_err());
        assert!(original == std::fs::read(root.join("state")).unwrap());
        let rotated = agent
            .rotate_abandoned_pending_exact(&scope, &pending, &proof)
            .unwrap();
        let committed = std::fs::read(root.join("state")).unwrap();
        let reopened = Agent::open(&root).unwrap();
        assert_eq!(
            reopened
                .rotate_abandoned_pending_exact(&scope, &pending, &proof)
                .unwrap(),
            rotated
        );
        assert!(committed == std::fs::read(root.join("state")).unwrap());
        assert!(
            matches!(reopened.inspection().unwrap(), AgentEnrollmentInspection::Ready { device_id, rotation: Some(r) } if device_id == rotated.new_device_id && r == rotated)
        );
    }

    #[test]
    fn read_only_scope_remains_exact_across_initialization_and_distinguishes_missing_state() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("synthetic-agent");
        let absent = Agent::inspect_scoped(&root).unwrap();
        assert_eq!(absent.inspection, AgentEnrollmentInspection::Uninitialized);
        assert!(id_valid(&absent.scope_id));
        assert!(!root.exists());
        let agent = Agent::init(&root).unwrap();
        let initialized = Agent::inspect_scoped(&root).unwrap();
        assert_eq!(initialized.scope_id, absent.scope_id);
        assert_eq!(initialized.scope_id, agent.scope_id().unwrap());
        assert_eq!(
            initialized.inspection,
            AgentEnrollmentInspection::Ready {
                device_id: agent.identity().unwrap(),
                rotation: None,
            }
        );
        assert_ne!(
            Agent::inspect_scoped(&temp.path().join("another"))
                .unwrap()
                .scope_id,
            initialized.scope_id
        );
        let incomplete = temp.path().join("incomplete");
        Store::create(&incomplete).unwrap();
        assert!(matches!(
            Agent::inspect_scoped(&incomplete),
            Err(Error::State)
        ));
        assert!(!incomplete.join("state").exists());
    }

    #[test]
    fn exact_init_join_and_heartbeat_reject_wrong_scope_or_identity_before_any_dispatch() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("agent");
        let other = temp.path().join("other");
        let scope = Agent::inspect_scoped(&root).unwrap().scope_id;
        let wrong_scope = Agent::inspect_scoped(&other).unwrap().scope_id;
        assert!(matches!(
            Agent::init_exact(&root, &wrong_scope),
            Err(Error::Unauthorized)
        ));
        assert!(!root.exists());
        let agent = Agent::init_exact(&root, &scope).unwrap();
        let id = agent.identity().unwrap();
        assert_eq!(agent.scope_id().unwrap(), scope);
        assert!(matches!(
            Agent::init_exact(&other, &scope),
            Err(Error::Unauthorized)
        ));
        assert!(!other.exists());
        let original = std::fs::read(root.join("state")).unwrap();
        assert!(matches!(
            Agent::init_exact(&root, &wrong_scope),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            Agent::init_exact(&root, &scope),
            Err(Error::AlreadyInitialized)
        ));
        assert_eq!(std::fs::read(root.join("state")).unwrap(), original);
        let incomplete = temp.path().join("incomplete");
        let empty_scope = Store::create(&incomplete).unwrap().scope_id().unwrap();
        assert!(matches!(
            Agent::init_exact(&incomplete, &empty_scope),
            Err(Error::State)
        ));
        assert!(!incomplete.join("state").exists());

        let host = h(&temp.path().join("host"));
        let running = Running::start(&host);
        let host_binding = host.binding().unwrap();
        let invitation = host
            .invite_exact(&host_binding, &id, "fixture", Duration::from_secs(60), true)
            .unwrap();
        assert!(matches!(
            agent.join_exact(&wrong_scope, &id, &invitation),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            agent.join_exact(&scope, &tls::random_id().unwrap(), &invitation),
            Err(Error::Unauthorized)
        ));
        assert!(
            matches!(host.inspect_enrollment(&host_binding,&id).unwrap().state,
            HostEnrollmentState::Pending{generation,..} if generation==invitation.enrollment_generation())
        );
        assert_eq!(std::fs::read(root.join("state")).unwrap(), original);
        agent.join_exact(&scope, &id, &invitation).unwrap();
        let binding = agent.binding().unwrap();
        let before = host.heartbeat_checkpoint(&host_binding, &id).unwrap();
        assert!(matches!(
            agent.poll_bound_exact(&wrong_scope, &binding, snap()),
            Err(Error::Unauthorized)
        ));
        assert_eq!(
            host.heartbeat_checkpoint(&host_binding, &id).unwrap(),
            before
        );
        let heartbeat = agent.poll_bound_exact(&scope, &binding, snap()).unwrap();
        assert!(host
            .heartbeat_checkpoint(&host_binding, &id)
            .unwrap()
            .confirms_after(&before, &heartbeat));
        running.stop();
    }

    #[test]
    fn legacy_joining_id_without_original_pin_cannot_adopt_or_rotate_even_if_displayed_host_matches(
    ) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("a");
        let agent = Agent::init(&root).unwrap();
        let host = h(&temp.path().join("host"));
        let invitation = invite(&host, &agent);
        // Construct a synthetic *old-format* durable marker, as if its TLS
        // response were lost before the Agent learned the Host's certificate.
        let key = {
            let _lock = agent.store.state_lock().unwrap();
            let mut state = agent.state().unwrap();
            state.joining_host = Some(invitation.host_id.clone());
            state.joining_evidence = None;
            agent.store.save(&state).unwrap();
            zeroize::Zeroizing::new(state.key.clone())
        };
        let running = Running::start(&host);
        let mut stream = tls::connect(
            invitation.endpoint,
            tls::client_config(&invitation.host_ca_der, None).unwrap(),
        )
        .unwrap();
        let request = Request::Join {
            version: VERSION,
            host_id: invitation.host_id.clone(),
            device_id: invitation.device_id.clone(),
            secret: invitation.secret.clone(),
            csr: tls::csr(&invitation.device_id, &key).unwrap(),
        };
        send(&mut stream, &request).unwrap();
        let Reply::Joined { receipt, .. } = receive::<_, Reply>(&mut stream).unwrap() else {
            panic!("fixture did not sign certificate");
        };
        let expected = host.binding().unwrap();
        let generation_id = invitation.enrollment_generation();
        let exported = host
            .public_enrollment_receipt_bound(
                &expected,
                &invitation.device_id,
                &generation_id,
                &receipt.client_fingerprint,
            )
            .unwrap();
        let reopened = Agent::open(&root).unwrap();
        let legacy = AgentEnrollmentInspection::LegacyJoining {
            device_id: invitation.device_id.clone(),
            host_id: invitation.host_id.clone(),
        };
        assert_eq!(reopened.inspection().unwrap(), legacy);
        let before = std::fs::read(root.join("state")).unwrap();
        assert!(matches!(
            reopened.resume_pending(&exported),
            Err(Error::EnrollmentReceiptUnavailable)
        ));
        host.revoke_enrollment_bound(
            &expected,
            &invitation.device_id,
            &receipt.client_fingerprint,
        )
        .unwrap();
        let guessed = PendingEnrollment {
            device_id: invitation.device_id.clone(),
            host: expected,
            generation: generation_id,
        };
        let proof = host
            .abandonment_receipt_bound(&guessed, Some(&receipt.client_fingerprint))
            .unwrap();
        assert!(reopened.rotate_abandoned_pending(&guessed, &proof).is_err());
        assert!(reopened
            .rotate_cancelled_ready(&reopened.scope_id().unwrap(), &guessed, &proof)
            .is_err());
        assert_eq!(reopened.inspection().unwrap(), legacy);
        assert_eq!(std::fs::read(root.join("state")).unwrap(), before);
        running.stop();
    }

    #[test]
    fn running_agent_refuses_replacement_even_for_same_device_id_and_never_sends_to_new_ca() {
        let temp = tempfile::tempdir().unwrap();
        let a = Agent::init(&temp.path().join("a")).unwrap();
        let b = Agent::init(&temp.path().join("b")).unwrap();
        let host_a = h(&temp.path().join("host-a"));
        let host_b = h(&temp.path().join("host-b"));
        let same_id = a.identity().unwrap();
        {
            let _lock = b.store.state_lock().unwrap();
            let mut state = b.state().unwrap();
            state.device_id = same_id.clone();
            b.store.save(&state).unwrap();
        }
        let run_a = Running::start(&host_a);
        let run_b = Running::start(&host_b);
        a.join(&invite(&host_a, &a)).unwrap();
        b.join(&invite(&host_b, &b)).unwrap();
        let expected = a.binding().unwrap();
        let changed = b.binding().unwrap();
        assert_eq!(expected.device_id, changed.device_id);
        assert_ne!(expected.host_fingerprint, changed.host_fingerprint);
        let stop = Arc::new(AtomicBool::new(false));
        let task = {
            let stop = stop.clone();
            let a = a.clone();
            let expected = expected.clone();
            thread::spawn(move || {
                a.run_bound(&expected, Duration::from_secs(1), &stop, || Ok(snap()))
            })
        };
        let until = Instant::now() + Duration::from_secs(5);
        while !host_a.overview().is_ok_and(|v| v.devices[0].online) {
            assert!(Instant::now() < until && !task.is_finished());
            thread::sleep(Duration::from_millis(20));
        }
        {
            let _b = b.store.state_lock().unwrap();
            let replacement = b.state().unwrap();
            // Synthetic same-user state replacement BETWEEN heartbeats, with
            // same ID but a different pinned Host and client certificate.
            let _a = a.store.state_lock().unwrap();
            a.store.save(&replacement).unwrap();
        }
        let until = Instant::now() + Duration::from_secs(5);
        while !task.is_finished() {
            assert!(Instant::now() < until);
            thread::sleep(Duration::from_millis(20));
        }
        assert!(matches!(task.join().unwrap(), Err(Error::Unauthorized)));
        assert!(matches!(
            a.poll_bound(&expected, snap()),
            Err(Error::Unauthorized)
        ));
        let never = host_b.overview().unwrap();
        assert_eq!(never.devices[0].revision, 0);
        assert!(never.devices[0].snapshot.is_none());
        stop.store(true, Ordering::Release);
        run_a.stop();
        run_b.stop();
    }
}
