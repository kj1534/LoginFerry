use super::*;
use crate::{
    tests::{h, invite, snap, Running},
    Agent, AgentEnrollmentInspection, PendingEnrollment,
};
use std::path::PathBuf;

/// A real authenticated TLS connection carrying v1 Join. The production
/// registry handler commits (or we deliberately stop just before it), then the
/// response connection is closed. No fake successful envelope is injected.
fn drop_join_reply(host: &Host, commit: bool) -> JoinHandle<Option<(JoinReceipt, String)>> {
    let (runner, listener, config, epoch) = {
        let _lock = host.store.state_lock().unwrap();
        let runner = host.store.lock("run.lock").unwrap();
        let mut state = host.state().unwrap();
        let listener = TcpListener::bind(state.endpoint).unwrap();
        let config = state.keys.config().unwrap();
        let epoch = tls::random_id().unwrap();
        state.epoch = Some(epoch.clone());
        state.receipt_capability_epoch = Some(epoch.clone());
        state.registry_write_epoch = Some(epoch.clone());
        host.store.save(&state).unwrap();
        (runner, listener, config, epoch)
    };
    let host = host.clone();
    thread::spawn(move || {
        let _runner = runner;
        let (socket, _) = listener.accept().unwrap();
        let mut stream = tls::accept(socket, config).unwrap();
        let request: Request = receive(&mut stream).unwrap();
        assert!(matches!(&request, Request::Join { .. }));
        if !commit {
            return None;
        }
        let Reply::Joined {
            receipt,
            client_cert_der,
        } = host.handle(&request, None, &epoch).unwrap()
        else {
            panic!("fixture join did not commit");
        };
        // Do not send Reply::Joined. The actual Agent must retain its
        // pre-dispatch pending marker after TLS EOF.
        Some((receipt, client_cert_der))
    })
}

struct Interrupted {
    // Stop the real resumed listener before the TempDir is dropped.
    _running: Running,
    _temp: tempfile::TempDir,
    host_root: PathBuf,
    agent_root: PathBuf,
    host: Host,
    agent: Agent,
    invitation: Invitation,
    pending: PendingEnrollment,
    committed: Option<(JoinReceipt, String)>,
}

fn interrupted(commit: bool) -> Interrupted {
    let temp = tempfile::tempdir().unwrap();
    let host_root = temp.path().join("host");
    let agent_root = temp.path().join("agent");
    let host = h(&host_root);
    let agent = Agent::init(&agent_root).unwrap();
    let invitation = invite(&host, &agent);
    let server = drop_join_reply(&host, commit);
    assert!(matches!(
        agent.join(&invitation),
        Err(Error::EnrollmentUncertain)
    ));
    let committed = server.join().unwrap();
    assert_eq!(committed.is_some(), commit);
    // A real reopen of both private state roots, not in-memory recovery.
    let host = Host::open(&host_root).unwrap();
    let agent = Agent::open(&agent_root).unwrap();
    let AgentEnrollmentInspection::Joining { pending } = agent.inspection().unwrap() else {
        panic!("uncertain generation was not retained");
    };
    assert_eq!(pending.device_id, invitation.device_id);
    assert_eq!(pending.host, host.binding().unwrap());
    assert_eq!(
        pending.generation,
        generation(&tls::digest(invitation.secret.as_bytes()))
    );
    assert_ne!(pending.generation, invitation.secret);
    assert_ne!(
        pending.generation,
        tls::digest(invitation.secret.as_bytes())
    );
    let running = Running::start(&host);
    Interrupted {
        _running: running,
        _temp: temp,
        host_root,
        agent_root,
        host,
        agent,
        invitation,
        pending,
        committed,
    }
}

fn read_receipt(fixture: &Interrupted) -> PublicEnrollmentReceipt {
    let committed = &fixture.committed.as_ref().unwrap().0;
    fixture
        .host
        .public_enrollment_receipt_bound(
            &fixture.pending.host,
            &fixture.pending.device_id,
            &fixture.pending.generation,
            &committed.client_fingerprint,
        )
        .unwrap()
}

#[test]
fn real_host_commit_then_lost_tls_reply_resumes_exact_original_public_certificate() {
    let fixture = interrupted(true);
    let committed = &fixture.committed.as_ref().unwrap().0;
    let cert = &fixture.committed.as_ref().unwrap().1;
    let inspection = fixture
        .host
        .inspect_enrollment(&fixture.pending.host, &fixture.pending.device_id)
        .unwrap();
    assert_eq!(
        inspection.state,
        HostEnrollmentState::Enrolled {
            client_fingerprint: committed.client_fingerprint.clone(),
            generation: Some(fixture.pending.generation.clone()),
            public_receipt: PublicReceiptState::Available,
            revision: 0,
        }
    );
    // Before first heartbeat, registry entry is paired but not online.
    let overview = fixture.host.overview().unwrap();
    assert_eq!(overview.devices.len(), 1);
    assert!(!overview.devices[0].online && overview.devices[0].snapshot.is_none());
    let visible = serde_json::to_string(&overview).unwrap();
    assert!(!visible.contains(cert));
    assert!(!visible.contains(&fixture.pending.generation));
    assert!(!visible.contains(&fixture.invitation.secret));

    let receipt = read_receipt(&fixture);
    assert_eq!(&receipt.client_cert_der, cert);
    assert_eq!(
        tls::cert_fingerprint(&receipt.client_cert_der).unwrap(),
        committed.client_fingerprint
    );
    let public_json = serde_json::to_string(&receipt).unwrap();
    assert!(!public_json.contains(&fixture.invitation.secret));
    let receipt: PublicEnrollmentReceipt = serde_json::from_str(&public_json).unwrap();
    assert_eq!(fixture.agent.resume_pending(&receipt).unwrap(), *committed);
    let reopened = Agent::open(&fixture.agent_root).unwrap();
    assert_eq!(
        reopened.inspection().unwrap(),
        AgentEnrollmentInspection::Joined {
            binding: receipt.binding.clone(),
            generation: Some(fixture.pending.generation.clone()),
            host_verification_pending: true,
        }
    );
    // Lose the resume command's receipt too. The same exact original
    // artifact is a readback, not a second local state write or join.
    let before = std::fs::read(fixture.agent_root.join("state")).unwrap();
    assert_eq!(reopened.resume_pending(&receipt).unwrap(), *committed);
    assert_eq!(
        std::fs::read(fixture.agent_root.join("state")).unwrap(),
        before
    );
    assert!(matches!(
        reopened.join(&fixture.invitation),
        Err(Error::AlreadyJoined)
    ));

    let host = Host::open(&fixture.host_root).unwrap();
    // The recovered certificate alone is not an accepted Host authorization.
    let heartbeat = reopened.poll_bound(&receipt.binding, snap()).unwrap();
    assert!(matches!(
        reopened.inspection().unwrap(),
        AgentEnrollmentInspection::Joined {
            host_verification_pending: false,
            ..
        }
    ));
    assert_eq!(heartbeat.client_fingerprint, committed.client_fingerprint);
    assert_eq!(heartbeat.revision, 1);
    let live = host.overview().unwrap();
    assert_eq!(live.devices.len(), 1);
    assert!(live.devices[0].online && live.devices[0].snapshot.is_some());
    assert_eq!(live.devices[0].revision, 1);
}

#[test]
fn wrong_scope_generation_certificate_or_key_cannot_change_uncertain_enrollment() {
    let fixture = interrupted(true);
    let receipt = read_receipt(&fixture);
    let before = fixture.agent.inspection().unwrap();
    let before_file = std::fs::read(fixture.agent_root.join("state")).unwrap();

    let mut wrong_host = fixture.pending.host.clone();
    wrong_host.host_id = tls::random_id().unwrap();
    assert!(matches!(
        fixture
            .host
            .inspect_enrollment(&wrong_host, &fixture.pending.device_id),
        Err(Error::HostBindingChanged)
    ));
    wrong_host = fixture.pending.host.clone();
    wrong_host.host_fingerprint = tls::random_id().unwrap();
    assert!(matches!(
        fixture.host.public_enrollment_receipt_bound(
            &wrong_host,
            &fixture.pending.device_id,
            &fixture.pending.generation,
            &receipt.binding.client_fingerprint,
        ),
        Err(Error::HostBindingChanged)
    ));
    assert!(matches!(
        fixture.host.revoke_enrollment_bound(
            &wrong_host,
            &fixture.pending.device_id,
            &receipt.binding.client_fingerprint,
        ),
        Err(Error::HostBindingChanged)
    ));
    assert!(fixture
        .host
        .public_enrollment_receipt_bound(
            &fixture.pending.host,
            &fixture.pending.device_id,
            &tls::random_id().unwrap(),
            &receipt.binding.client_fingerprint,
        )
        .is_err());
    assert!(fixture
        .host
        .public_enrollment_receipt_bound(
            &fixture.pending.host,
            &fixture.pending.device_id,
            &fixture.pending.generation,
            &tls::random_id().unwrap(),
        )
        .is_err());

    let mut bad = Vec::new();
    let mut wrong = receipt.clone();
    wrong.binding.device_id = tls::random_id().unwrap();
    bad.push(wrong);
    let mut wrong = receipt.clone();
    wrong.binding.host_id = tls::random_id().unwrap();
    bad.push(wrong);
    let mut wrong = receipt.clone();
    wrong
        .binding
        .endpoint
        .set_port(if wrong.binding.endpoint.port() == 1 {
            2
        } else {
            1
        });
    bad.push(wrong);
    let mut wrong = receipt.clone();
    wrong.binding.host_fingerprint = tls::random_id().unwrap();
    bad.push(wrong);
    let mut wrong = receipt.clone();
    wrong.generation = tls::random_id().unwrap();
    bad.push(wrong);
    let mut wrong = receipt.clone();
    wrong.binding.client_fingerprint = tls::random_id().unwrap();
    bad.push(wrong);
    let mut wrong = receipt.clone();
    wrong.client_cert_der = "not-a-certificate".into();
    bad.push(wrong);
    // Even a certificate signed by the exact original CA, at the same
    // device name, cannot be adopted when its key is not the local key.
    let other_key = tls::agent_key().unwrap();
    let other_cert = {
        let _lock = fixture.host.store.state_lock().unwrap();
        let state = fixture.host.state().unwrap();
        state
            .keys
            .sign_client(
                &fixture.pending.device_id,
                &tls::csr(&fixture.pending.device_id, &other_key).unwrap(),
            )
            .unwrap()
    };
    let mut wrong = receipt.clone();
    wrong.binding.client_fingerprint = tls::cert_fingerprint(&other_cert).unwrap();
    wrong.client_cert_der = other_cert;
    bad.push(wrong);
    for wrong in bad {
        assert!(fixture.agent.resume_pending(&wrong).is_err());
        assert_eq!(fixture.agent.inspection().unwrap(), before);
        assert_eq!(
            std::fs::read(fixture.agent_root.join("state")).unwrap(),
            before_file
        );
    }
    // A replaced local store with identical displayed ID cannot borrow
    // the cert for a different key; see the Agent-specific mismatch tests.
    assert_eq!(fixture.host.overview().unwrap().devices[0].revision, 0);
}

#[test]
fn committed_public_receipt_export_refuses_revoked_generation_and_old_hosts_without_certificate() {
    let fixture = interrupted(true);
    let receipt = read_receipt(&fixture);
    // This stale public certificate is not a valid current authorization
    // after revocation. Registry checks remain authoritative for every
    // network heartbeat, regardless of the local certificate's existence.
    fixture
        .host
        .revoke_enrollment_bound(
            &fixture.pending.host,
            &fixture.pending.device_id,
            &receipt.binding.client_fingerprint,
        )
        .unwrap();
    assert!(matches!(
        fixture.host.public_enrollment_receipt_bound(
            &fixture.pending.host,
            &fixture.pending.device_id,
            &fixture.pending.generation,
            &receipt.binding.client_fingerprint,
        ),
        Err(Error::Revoked)
    ));
    let inspection = fixture
        .host
        .inspect_enrollment(&fixture.pending.host, &fixture.pending.device_id)
        .unwrap();
    assert!(
        matches!(&inspection.state,HostEnrollmentState::Revoked{generation:Some(id),..}
        if id == &fixture.pending.generation)
    );
    // A previously exported public cert alone is deliberately NOT a fresh
    // review or proof of online state. Even if it is restored locally from a
    // prior trusted receipt, the application rejects this stale binding.
    fixture.agent.resume_pending(&receipt).unwrap();
    assert!(matches!(
        fixture.agent.poll_bound(&receipt.binding, snap()),
        Err(Error::Revoked)
    ));
    assert!(!fixture.host.overview().unwrap().devices[0].online);
    assert!(matches!(
        fixture.agent.inspection().unwrap(),
        AgentEnrollmentInspection::Joined {
            host_verification_pending: true,
            ..
        }
    ));

    let fixture = interrupted(true);
    let fp = fixture
        .committed
        .as_ref()
        .unwrap()
        .0
        .client_fingerprint
        .clone();
    // Synthetic historical Host state: no public certificate captured in v1.
    {
        let _lock = fixture.host.store.state_lock().unwrap();
        let mut state = fixture.host.state().unwrap();
        state.devices[0].issued_enrollment = None;
        fixture.host.store.save(&state).unwrap();
    }
    let host = Host::open(&fixture.host_root).unwrap();
    assert!(matches!(
        host.inspect_enrollment(&fixture.pending.host, &fixture.pending.device_id)
            .unwrap()
            .state,
        HostEnrollmentState::Enrolled {
            generation: None,
            public_receipt: PublicReceiptState::LegacyUnavailable,
            ..
        }
    ));
    assert!(matches!(
        host.public_enrollment_receipt_bound(
            &fixture.pending.host,
            &fixture.pending.device_id,
            &fixture.pending.generation,
            &fp,
        ),
        Err(Error::EnrollmentReceiptUnavailable)
    ));
    assert!(matches!(
        host.invite_exact(
            &fixture.pending.host,
            &fixture.pending.device_id,
            "no duplicate",
            Duration::from_secs(60),
            false
        ),
        Err(Error::AlreadyJoined)
    ));
    // New Agent, older Host: the exact original Host pin was persisted, but
    // the revoked historical device has no generation/DER in its registry.
    // Do not fill in the missing Host generation from the caller.
    host.revoke_enrollment_bound(&fixture.pending.host, &fixture.pending.device_id, &fp)
        .unwrap();
    let legacy_revoked = host
        .inspect_enrollment(&fixture.pending.host, &fixture.pending.device_id)
        .unwrap();
    assert!(matches!(
        &legacy_revoked.state,
        HostEnrollmentState::Revoked {
            generation: None,
            ..
        }
    ));
    let before = std::fs::read(fixture.host_root.join("state")).unwrap();
    assert!(matches!(
        host.abandonment_receipt_bound(&fixture.pending, Some(&fp)),
        Err(Error::EnrollmentReceiptUnavailable)
    ));
    assert!(before == std::fs::read(fixture.host_root.join("state")).unwrap());
    assert!(host.overview().unwrap().devices[0].revoked);
}

#[test]
fn lost_before_commit_can_cancel_exact_generation_and_explicitly_rotate_only_pending_identity() {
    let fixture = interrupted(false);
    let host = &fixture.host;
    let pending = &fixture.pending;
    let before = host
        .inspect_enrollment(&pending.host, &pending.device_id)
        .unwrap();
    assert!(
        matches!(&before.state, HostEnrollmentState::Pending{generation,active:true,..}
        if generation == &pending.generation)
    );
    assert!(host.abandonment_receipt_bound(pending, None).is_err());
    assert!(host
        .cancel_pending_bound(
            &pending.host,
            &pending.device_id,
            &tls::random_id().unwrap()
        )
        .is_err());
    assert_eq!(
        host.inspect_enrollment(&pending.host, &pending.device_id)
            .unwrap(),
        before
    );
    let mut wrong_host = pending.host.clone();
    wrong_host.host_fingerprint = tls::random_id().unwrap();
    assert!(host
        .cancel_pending_bound(&wrong_host, &pending.device_id, &pending.generation)
        .is_err());
    assert!(host
        .invite_exact(
            &wrong_host,
            &pending.device_id,
            "wrong",
            Duration::from_secs(60),
            false
        )
        .is_err());
    let canceled = host
        .cancel_pending_bound(&pending.host, &pending.device_id, &pending.generation)
        .unwrap();
    assert_eq!(
        canceled.state,
        HostEnrollmentState::Cancelled {
            generation: pending.generation.clone()
        }
    );
    let reopened_host = Host::open(&fixture.host_root).unwrap();
    let fresh = reopened_host
        .inspect_enrollment(&pending.host, &pending.device_id)
        .unwrap();
    assert_eq!(fresh, canceled);
    let after_cancel = std::fs::read(fixture.host_root.join("state")).unwrap();
    assert_eq!(
        reopened_host
            .cancel_pending_bound(&pending.host, &pending.device_id, &pending.generation)
            .unwrap(),
        canceled
    );
    let proof = reopened_host
        .abandonment_receipt_bound(pending, None)
        .unwrap();
    assert!(matches!(
        proof.claims.disposition,
        AbandonmentDisposition::Cancelled
    ));
    assert!(proof == host.abandonment_receipt_bound(pending, None).unwrap());
    assert_eq!(
        std::fs::read(fixture.host_root.join("state")).unwrap(),
        after_cancel
    );
    assert!(matches!(
        host.invite_exact(
            &pending.host,
            &pending.device_id,
            "old",
            Duration::from_secs(60),
            true
        ),
        Err(Error::AbandonedEnrollment)
    ));
    assert!(matches!(
        host.invite(&pending.device_id, "old", Duration::from_secs(60)),
        Err(Error::AbandonedEnrollment)
    ));
    assert!(matches!(
        host.heartbeat_checkpoint(&pending.host, &pending.device_id),
        Err(Error::AbandonedEnrollment)
    ));
    assert!(!serde_json::to_string(&host.overview().unwrap())
        .unwrap()
        .contains(&proof.signature));
    let mut mismatched = proof.clone();
    mismatched.claims.pending.host.host_fingerprint = tls::random_id().unwrap();
    assert!(fixture
        .agent
        .rotate_abandoned_pending(pending, &mismatched)
        .is_err());
    let mut bad_signature = proof.clone();
    bad_signature.signature = "not-a-valid-proof".into();
    assert!(fixture
        .agent
        .rotate_abandoned_pending(pending, &bad_signature)
        .is_err());
    // Explicit user-approved rotation requires the original Host's signed
    // tombstone proof, not an absence or a mutable unsigned JSON assertion.
    let rotation = fixture
        .agent
        .rotate_abandoned_pending(pending, &proof)
        .unwrap();
    let new_id = rotation.new_device_id.clone();
    assert_ne!(new_id, pending.device_id);
    let agent = Agent::open(&fixture.agent_root).unwrap();
    assert_eq!(
        agent.inspection().unwrap(),
        AgentEnrollmentInspection::Ready {
            device_id: new_id.clone(),
            rotation: Some(rotation.clone()),
        }
    );
    let after_rotation = std::fs::read(fixture.agent_root.join("state")).unwrap();
    assert_eq!(
        agent.rotate_abandoned_pending(pending, &proof).unwrap(),
        rotation
    );
    assert_eq!(
        std::fs::read(fixture.agent_root.join("state")).unwrap(),
        after_rotation
    );
    assert!(agent
        .rotate_abandoned_pending(pending, &bad_signature)
        .is_err());
    assert!(matches!(
        agent.join(&fixture.invitation),
        Err(Error::InviteRejected)
    ));
    let new_invitation = host
        .invite_exact(
            &pending.host,
            &new_id,
            "new agent",
            Duration::from_secs(60),
            true,
        )
        .unwrap();
    assert_eq!(agent.join(&new_invitation).unwrap().device_id, new_id);
    assert_eq!(host.overview().unwrap().devices.len(), 1);
}

#[test]
fn stale_cancel_cannot_remove_reissued_invite_or_revoke_committed_device() {
    let fixture = interrupted(false);
    let pending = &fixture.pending;
    assert!(matches!(
        fixture.host.invite_exact(
            &pending.host,
            &pending.device_id,
            "unreviewed replacement",
            Duration::from_secs(60),
            false
        ),
        Err(Error::PendingInvitation)
    ));
    // A legacy explicit reissue path can still race with the exact UI.
    // The previously reviewed generation must not cancel its replacement.
    let next = fixture
        .host
        .invite(&pending.device_id, "new invite", Duration::from_secs(60))
        .unwrap();
    let next_generation = generation(&tls::digest(next.secret.as_bytes()));
    assert_ne!(next_generation, pending.generation);
    assert!(matches!(
        fixture
            .host
            .cancel_pending_bound(&pending.host, &pending.device_id, &pending.generation),
        Err(Error::Unauthorized)
    ));
    assert!(
        matches!(fixture.host.inspect_enrollment(&pending.host,&pending.device_id).unwrap().state,
        HostEnrollmentState::Pending{generation,..} if generation==next_generation)
    );
    fixture
        .host
        .cancel_pending_bound(&pending.host, &pending.device_id, &next_generation)
        .unwrap();

    let fixture = interrupted(true);
    assert!(matches!(
        fixture.host.cancel_pending_bound(
            &fixture.pending.host,
            &fixture.pending.device_id,
            &fixture.pending.generation
        ),
        Err(Error::AlreadyJoined)
    ));
    assert!(!fixture.host.overview().unwrap().devices[0].revoked);
}

#[test]
fn racing_commit_and_exact_cancel_are_mutually_exclusive_on_the_registry() {
    let temp = tempfile::tempdir().unwrap();
    let host = h(&temp.path().join("host"));
    let agent = Agent::init(&temp.path().join("agent")).unwrap();
    let invitation = invite(&host, &agent);
    let expected = host.binding().unwrap();
    let device_id = invitation.device_id.clone();
    let generation_id = generation(&tls::digest(invitation.secret.as_bytes()));
    let (runner, listener, config, epoch) = {
        let _lock = host.store.state_lock().unwrap();
        let runner = host.store.lock("run.lock").unwrap();
        let mut state = host.state().unwrap();
        let listener = TcpListener::bind(state.endpoint).unwrap();
        let config = state.keys.config().unwrap();
        let epoch = tls::random_id().unwrap();
        state.epoch = Some(epoch.clone());
        state.receipt_capability_epoch = Some(epoch.clone());
        state.registry_write_epoch = Some(epoch.clone());
        host.store.save(&state).unwrap();
        (runner, listener, config, epoch)
    };
    let gate = Arc::new(std::sync::Barrier::new(2));
    let server = {
        let host = host.clone();
        let gate = gate.clone();
        thread::spawn(move || {
            let _runner = runner;
            let (socket, _) = listener.accept().unwrap();
            let mut stream = tls::accept(socket, config).unwrap();
            let request: Request = receive(&mut stream).unwrap();
            gate.wait();
            // Both contenders now operate on the exact generation under the
            // same real registry lock. A rejected request never commits.
            let reply = match host.handle(&request, None, &epoch) {
                Ok(reply) => reply,
                Err(Error::InviteRejected) => Reply::Rejected {
                    code: Failure::InviteRejected,
                },
                Err(error) => panic!("unexpected fixture result: {error:?}"),
            };
            send(&mut stream, &reply).unwrap();
        })
    };
    let joining = {
        let agent = agent.clone();
        thread::spawn(move || agent.join(&invitation))
    };
    gate.wait();
    let cancel = host.cancel_pending_bound(&expected, &device_id, &generation_id);
    let join = joining.join().unwrap();
    server.join().unwrap();
    match (cancel, join) {
        (Ok(canceled), Err(Error::InviteRejected)) => {
            assert_eq!(
                canceled.state,
                HostEnrollmentState::Cancelled {
                    generation: generation_id.clone()
                }
            );
            assert_eq!(
                host.inspect_enrollment(&expected, &device_id)
                    .unwrap()
                    .state,
                HostEnrollmentState::Cancelled {
                    generation: generation_id
                }
            );
            assert_eq!(
                agent.inspection().unwrap(),
                AgentEnrollmentInspection::Ready {
                    device_id,
                    rotation: None
                }
            );
        }
        (Err(Error::AlreadyJoined), Ok(joined)) => {
            assert_eq!(joined.device_id, device_id);
            assert!(
                matches!(host.inspect_enrollment(&expected,&device_id).unwrap().state,
                HostEnrollmentState::Enrolled{generation:Some(id),..} if id==generation_id)
            );
            assert_eq!(host.overview().unwrap().devices.len(), 1);
            assert!(!host.overview().unwrap().devices[0].revoked);
        }
        other => panic!("join and cancel did not serialize: {other:?}"),
    }
}

#[test]
fn already_locally_joined_after_lost_outer_receipt_needs_only_exact_binding_readback() {
    let temp = tempfile::tempdir().unwrap();
    let host_root = temp.path().join("host");
    let agent_root = temp.path().join("agent");
    let host = h(&host_root);
    let agent = Agent::init(&agent_root).unwrap();
    let running = Running::start(&host);
    let invitation = invite(&host, &agent);
    // Simulate outer SSH stdout loss *after* agent.join committed locally.
    let joined = agent.join(&invitation).unwrap();
    drop(agent);
    let reopened = Agent::open(&agent_root).unwrap();
    let AgentEnrollmentInspection::Joined {
        binding,
        generation: Some(generation),
        host_verification_pending: false,
    } = reopened.inspection().unwrap()
    else {
        panic!("existing certificate binding not recoverable");
    };
    let host_binding = host.binding().unwrap();
    assert_eq!(binding.device_id, joined.device_id);
    assert_eq!(binding.host_id, host_binding.host_id);
    assert_eq!(binding.endpoint, host_binding.endpoint);
    assert_eq!(binding.host_fingerprint, host_binding.host_fingerprint);
    assert!(
        matches!(host.inspect_enrollment(&host_binding,&binding.device_id).unwrap().state,
        HostEnrollmentState::Enrolled{client_fingerprint,generation:Some(id),revision:0,..}
        if client_fingerprint == binding.client_fingerprint && id == generation)
    );
    assert_eq!(reopened.poll_bound(&binding, snap()).unwrap().revision, 1);
    assert_eq!(host.overview().unwrap().devices.len(), 1);
    // The previous-format Host has no durable public receipt, but an
    // already-enrolled Agent's existing certificate continues to work.
    {
        let _lock = host.store.state_lock().unwrap();
        let mut state = host.state().unwrap();
        state.devices[0].issued_enrollment = None;
        host.store.save(&state).unwrap();
    }
    assert!(matches!(
        host.inspect_enrollment(&host_binding, &binding.device_id)
            .unwrap()
            .state,
        HostEnrollmentState::Enrolled {
            public_receipt: PublicReceiptState::LegacyUnavailable,
            ..
        }
    ));
    assert_eq!(reopened.poll_bound(&binding, snap()).unwrap().revision, 2);
    running.stop();
}

#[test]
fn explicitly_revoked_original_generation_can_rotate_pending_peer_without_reusing_grant() {
    let fixture = interrupted(true);
    let receipt = read_receipt(&fixture);
    assert!(fixture
        .host
        .abandonment_receipt_bound(&fixture.pending, Some(&receipt.binding.client_fingerprint))
        .is_err());
    fixture
        .host
        .revoke_enrollment_bound(
            &fixture.pending.host,
            &fixture.pending.device_id,
            &receipt.binding.client_fingerprint,
        )
        .unwrap();
    let proof = fixture
        .host
        .abandonment_receipt_bound(&fixture.pending, Some(&receipt.binding.client_fingerprint))
        .unwrap();
    assert!(matches!(
        &proof.claims.disposition,
        AbandonmentDisposition::Revoked {
            legacy_generation: false,
            ..
        }
    ));
    let mut wrong = fixture.pending.clone();
    wrong.generation = tls::random_id().unwrap();
    assert!(fixture
        .host
        .abandonment_receipt_bound(&wrong, Some(&receipt.binding.client_fingerprint))
        .is_err());
    let mut tampered = proof.clone();
    tampered.claims.pending.generation = wrong.generation;
    assert!(fixture
        .agent
        .rotate_abandoned_pending(&fixture.pending, &tampered)
        .is_err());
    let rotation = fixture
        .agent
        .rotate_abandoned_pending(&fixture.pending, &proof)
        .unwrap();
    let new_id = rotation.new_device_id.clone();
    assert_ne!(new_id, fixture.pending.device_id);
    assert!(fixture.agent.resume_pending(&receipt).is_err());
    assert!(matches!(
        fixture.host.invite_exact(
            &fixture.pending.host,
            &fixture.pending.device_id,
            "old revoked device",
            Duration::from_secs(60),
            false
        ),
        Err(Error::AlreadyJoined)
    ));
    let inv = fixture
        .host
        .invite_exact(
            &fixture.pending.host,
            &new_id,
            "fresh identity",
            Duration::from_secs(60),
            true,
        )
        .unwrap();
    let joined = fixture.agent.join(&inv).unwrap();
    assert_eq!(joined.device_id, new_id);
    assert_ne!(
        joined.client_fingerprint,
        receipt.binding.client_fingerprint
    );
    let overview = fixture.host.overview().unwrap();
    assert_eq!(overview.devices.len(), 2);
    assert!(overview
        .devices
        .iter()
        .any(|d| d.id == fixture.pending.device_id && d.revoked && !d.online));
}

#[test]
fn two_agent_handles_resume_only_one_original_binding_and_never_issue_a_new_join() {
    let fixture = interrupted(true);
    let receipt = read_receipt(&fixture);
    let gate = Arc::new(std::sync::Barrier::new(3));
    let run = |agent: Agent, receipt: PublicEnrollmentReceipt| {
        let gate = gate.clone();
        thread::spawn(move || {
            gate.wait();
            agent.resume_pending(&receipt)
        })
    };
    let a = run(fixture.agent.clone(), receipt.clone());
    let b = run(Agent::open(&fixture.agent_root).unwrap(), receipt.clone());
    gate.wait();
    let replies = [a.join().unwrap(), b.join().unwrap()];
    assert!(replies.iter().any(Result::is_ok));
    for reply in replies {
        match reply {
            Ok(joined) => assert_eq!(&joined, &fixture.committed.as_ref().unwrap().0),
            Err(Error::Busy) => {}
            Err(other) => panic!("unexpected recovery result: {other:?}"),
        }
    }
    assert_eq!(
        Agent::open(&fixture.agent_root).unwrap().binding().unwrap(),
        receipt.binding
    );
    assert_eq!(fixture.host.overview().unwrap().devices.len(), 1);
    assert_eq!(fixture.host.overview().unwrap().devices[0].revision, 0);
}

#[test]
fn heartbeat_checkpoint_requires_current_live_listener_exact_receipt_and_strict_revision_growth() {
    let temp = tempfile::tempdir().unwrap();
    let host_root = temp.path().join("host");
    let host = h(&host_root);
    let agent = Agent::init(&temp.path().join("agent")).unwrap();
    let invitation = invite(&host, &agent);
    let expected = host.binding().unwrap();
    let device_id = invitation.device_id.clone();
    assert!(matches!(
        host.heartbeat_checkpoint(&expected, &device_id),
        Err(Error::HostNotRunning)
    ));

    let running = Running::start(&host);
    let before = std::fs::read(host_root.join("state")).unwrap();
    let pending = host.heartbeat_checkpoint(&expected, &device_id).unwrap();
    assert!(pending.valid());
    assert_eq!(pending.revision, 0);
    assert!(pending.client_fingerprint.is_none() && pending.last_seen.is_none() && !pending.online);
    assert_eq!(std::fs::read(host_root.join("state")).unwrap(), before);
    let joined = agent.join(&invitation).unwrap();
    let paired = host.heartbeat_checkpoint(&expected, &device_id).unwrap();
    assert_eq!(paired.listener_epoch, pending.listener_epoch);
    assert_eq!(
        paired.client_fingerprint.as_deref(),
        Some(joined.client_fingerprint.as_str())
    );
    assert_eq!(paired.revision, 0);
    assert!(!paired.online && paired.last_seen.is_none());
    assert!(!paired.advanced_after(&pending));

    let binding = agent.binding().unwrap();
    let first = agent.poll_bound(&binding, snap()).unwrap();
    let actual = host.heartbeat_checkpoint(&expected, &device_id).unwrap();
    assert!(actual.confirms_after(&pending, &first));
    assert!(actual.confirms_after(&paired, &first));
    assert!(!actual.confirms_after(&actual, &first));
    assert!(!actual.advanced_after(&actual));
    assert_eq!(actual.last_seen, Some(first.received_at));
    assert!(actual.online);
    assert_eq!(actual.revision, 1);
    let mut mismatched = actual.clone();
    mismatched.listener_epoch = tls::random_id().unwrap();
    assert!(!mismatched.confirms_after(&paired, &first));
    mismatched = actual.clone();
    mismatched.host.host_fingerprint = tls::random_id().unwrap();
    assert!(!mismatched.confirms_after(&paired, &first));
    mismatched = actual.clone();
    mismatched.device_id = tls::random_id().unwrap();
    assert!(!mismatched.confirms_after(&paired, &first));
    mismatched = actual.clone();
    mismatched.last_seen = Some(first.received_at.saturating_add(1));
    assert!(!mismatched.confirms_after(&paired, &first));
    let mut wrong_baseline = paired.clone();
    wrong_baseline.client_fingerprint = Some(tls::random_id().unwrap());
    assert!(!actual.confirms_after(&wrong_baseline, &first));

    let second = agent.poll_bound(&binding, snap()).unwrap();
    let newer = host.heartbeat_checkpoint(&expected, &device_id).unwrap();
    assert!(newer.confirms_after(&actual, &second));
    assert!(newer.advanced_after(&actual));
    assert!(!newer.confirms_after(&actual, &first));
    // Even a genuine older receipt from after the initial baseline is not
    // this newer registry row. Keep exact matching rather than fuzzy times.
    assert!(!newer.confirms_after(&pending, &first));
    assert_eq!(newer.revision, 2);
    assert_eq!(host.overview().unwrap().devices[0].revision, newer.revision);
    running.stop();
}

#[test]
fn heartbeat_checkpoint_restart_stales_previous_epoch_and_cannot_confirm_stopped_or_revoked_peer() {
    let temp = tempfile::tempdir().unwrap();
    let host = h(&temp.path().join("host"));
    let agent = Agent::init(&temp.path().join("agent")).unwrap();
    let invitation = invite(&host, &agent);
    let expected = host.binding().unwrap();
    let running = Running::start(&host);
    let joined = agent.join(&invitation).unwrap();
    let binding = agent.binding().unwrap();
    let before = host
        .heartbeat_checkpoint(&expected, &joined.device_id)
        .unwrap();
    let first = agent.poll_bound(&binding, snap()).unwrap();
    let previous = host
        .heartbeat_checkpoint(&expected, &joined.device_id)
        .unwrap();
    assert!(previous.confirms_after(&before, &first));
    running.stop();
    assert!(matches!(
        host.heartbeat_checkpoint(&expected, &joined.device_id),
        Err(Error::HostNotRunning)
    ));

    let running = Running::start(&host);
    let restarted = host
        .heartbeat_checkpoint(&expected, &joined.device_id)
        .unwrap();
    assert_ne!(restarted.listener_epoch, previous.listener_epoch);
    assert_eq!(restarted.revision, previous.revision);
    assert_eq!(restarted.last_seen, previous.last_seen);
    assert!(!restarted.online);
    assert!(!restarted.confirms_after(&previous, &first));
    let second = agent.poll_bound(&binding, snap()).unwrap();
    let fresh = host
        .heartbeat_checkpoint(&expected, &joined.device_id)
        .unwrap();
    assert!(fresh.confirms_after(&restarted, &second));
    assert!(!fresh.advanced_after(&previous));
    assert!(!fresh.confirms_after(&previous, &second));
    host.revoke_enrollment_bound(&expected, &joined.device_id, &joined.client_fingerprint)
        .unwrap();
    assert!(matches!(
        host.heartbeat_checkpoint(&expected, &joined.device_id),
        Err(Error::Revoked)
    ));
    assert!(matches!(
        host.heartbeat_checkpoint(&expected, &tls::random_id().unwrap()),
        Err(Error::UnknownDevice)
    ));
    running.stop();
}

#[test]
fn checkpoint_observes_existing_persistent_agent_without_dispatching_a_competing_poller() {
    let temp = tempfile::tempdir().unwrap();
    let host = h(&temp.path().join("host"));
    let agent = Agent::init(&temp.path().join("agent")).unwrap();
    let running = Running::start(&host);
    let joined = agent.join(&invite(&host, &agent)).unwrap();
    let binding = agent.binding().unwrap();
    let expected = host.binding().unwrap();
    let first = host
        .heartbeat_checkpoint(&expected, &joined.device_id)
        .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let existing_runner = {
        let agent = agent.clone();
        let stop = stop.clone();
        thread::spawn(move || {
            agent.run_bound(&binding, Duration::from_secs(1), &stop, || Ok(snap()))
        })
    };
    let observe_growth = |baseline: &HeartbeatCheckpoint| {
        let until = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let checked = host
                .heartbeat_checkpoint(&expected, &joined.device_id)
                .unwrap();
            if checked.advanced_after(baseline) {
                assert_eq!(
                    checked.client_fingerprint.as_deref(),
                    Some(joined.client_fingerprint.as_str())
                );
                return checked;
            }
            assert!(std::time::Instant::now() < until && !existing_runner.is_finished());
            thread::sleep(Duration::from_millis(20));
        }
    };
    // Two distinct current-epoch heartbeats from the one existing runner.
    // No call to Agent::poll or another run/host state mutation.
    let second = observe_growth(&first);
    let third = observe_growth(&second);
    assert!(third.revision > second.revision && second.revision > first.revision);
    stop.store(true, Ordering::Release);
    existing_runner.join().unwrap().unwrap();
    running.stop();
}

#[test]
fn checkpoint_never_turns_absent_expired_or_wrong_host_into_active_pending_baseline() {
    let temp = tempfile::tempdir().unwrap();
    let host = h(&temp.path().join("host"));
    let agent = Agent::init(&temp.path().join("agent")).unwrap();
    let invitation = invite(&host, &agent);
    let expected = host.binding().unwrap();
    let running = Running::start(&host);
    assert!(matches!(
        host.heartbeat_checkpoint(&expected, &tls::random_id().unwrap()),
        Err(Error::UnknownDevice)
    ));
    let mut wrong = expected.clone();
    wrong.host_fingerprint = tls::random_id().unwrap();
    assert!(matches!(
        host.heartbeat_checkpoint(&wrong, &invitation.device_id),
        Err(Error::HostBindingChanged)
    ));
    // A real registry entry that is no longer within its validity period.
    {
        let _lock = host.store.state_lock().unwrap();
        let mut state = host.state().unwrap();
        let observed = now().unwrap();
        state.invited[0].issued_at = observed - 2;
        state.invited[0].expires_at = observed - 1;
        host.store.save(&state).unwrap();
    }
    assert!(matches!(
        host.heartbeat_checkpoint(&expected, &invitation.device_id),
        Err(Error::InviteRejected)
    ));
    assert!(matches!(
        host.inspect_enrollment(&expected, &invitation.device_id)
            .unwrap()
            .state,
        HostEnrollmentState::Pending { active: false, .. }
    ));
    running.stop();
}

#[test]
fn active_old_listener_cannot_lend_durable_receipt_capability_but_existing_binding_can_heartbeat() {
    let temp = tempfile::tempdir().unwrap();
    let host_root = temp.path().join("host");
    let host = h(&host_root);
    let agent = Agent::init(&temp.path().join("agent")).unwrap();
    let other = Agent::init(&temp.path().join("other")).unwrap();
    let running = Running::start(&host);
    let expected = host.binding().unwrap();
    let joined = agent.join(&invite(&host, &agent)).unwrap();
    let binding = agent.binding().unwrap();
    let generation = match agent.inspection().unwrap() {
        AgentEnrollmentInspection::Joined {
            generation: Some(id),
            ..
        } => id,
        _ => panic!("native enrollment generation missing"),
    };
    // Synthetic mixed-version state: listener lock remains held and old
    // registration has no durable certificate generation. Disk CLI being
    // newer must not lend this active listener a receipt capability.
    {
        let _lock = host.store.state_lock().unwrap();
        let mut state = host.state().unwrap();
        state.receipt_capability_epoch = None;
        state.registry_write_epoch = None;
        state.devices[0].issued_enrollment = None;
        host.store.save(&state).unwrap();
    }
    assert!(!host.receipt_capability(&expected).unwrap());
    let baseline = host
        .heartbeat_checkpoint(&expected, &joined.device_id)
        .unwrap();
    assert!(!baseline.receipt_capable);
    let before = std::fs::read(host_root.join("state")).unwrap();
    assert!(matches!(
        host.invite_exact(
            &expected,
            &other.identity().unwrap(),
            "other",
            Duration::from_secs(60),
            false
        ),
        Err(Error::EnrollmentCapabilityUnavailable)
    ));
    assert!(matches!(
        host.public_enrollment_receipt_bound(
            &expected,
            &joined.device_id,
            &generation,
            &joined.client_fingerprint
        ),
        Err(Error::EnrollmentCapabilityUnavailable)
    ));
    assert_eq!(std::fs::read(host_root.join("state")).unwrap(), before);
    // Existing certificate exact Host/device/pin/fingerprint may be used for
    // a heartbeat, but no invitation/receipt is synthesized from it.
    let heartbeat = agent.poll_bound(&binding, snap()).unwrap();
    let current = host
        .heartbeat_checkpoint(&expected, &joined.device_id)
        .unwrap();
    assert!(current.confirms_after(&baseline, &heartbeat));
    assert!(!current.receipt_capable);
    running.stop();
    assert!(matches!(
        host.receipt_capability(&expected),
        Err(Error::HostNotRunning)
    ));
    assert!(matches!(
        host.invite_exact(
            &expected,
            &other.identity().unwrap(),
            "other",
            Duration::from_secs(60),
            false
        ),
        Err(Error::HostNotRunning)
    ));
    let running = Running::start(&host);
    assert!(host.receipt_capability(&expected).unwrap());
    let new_baseline = host
        .heartbeat_checkpoint(&expected, &joined.device_id)
        .unwrap();
    assert!(new_baseline.receipt_capable && !new_baseline.online);
    assert!(!new_baseline.advanced_after(&current));
    host.invite_exact(
        &expected,
        &other.identity().unwrap(),
        "other",
        Duration::from_secs(60),
        true,
    )
    .unwrap();
    running.stop();
}

#[test]
fn ready_old_id_cancelled_before_delivery_requires_signed_cancel_and_exact_scope_to_reset() {
    let temp = tempfile::tempdir().unwrap();
    let host_root = temp.path().join("host");
    let root = temp.path().join("agent");
    let host = h(&host_root);
    let agent = Agent::init(&root).unwrap();
    let scope = agent.scope_id().unwrap();
    let running = Running::start(&host);
    let binding = host.binding().unwrap();
    let id = agent.identity().unwrap();
    let invitation = host
        .invite_exact(
            &binding,
            &id,
            "not delivered",
            Duration::from_secs(60),
            true,
        )
        .unwrap();
    let pending = PendingEnrollment {
        device_id: id.clone(),
        host: binding.clone(),
        generation: invitation.enrollment_generation(),
    };
    assert!(
        matches!(agent.inspection().unwrap(),AgentEnrollmentInspection::Ready{device_id,rotation:None} if device_id==id)
    );
    host.cancel_pending_bound(&binding, &id, &pending.generation)
        .unwrap();
    let proof = host.abandonment_receipt_bound(&pending, None).unwrap();
    assert!(matches!(
        proof.claims.disposition,
        AbandonmentDisposition::Cancelled
    ));
    // No invented local joining marker. The explicit Ready-reset route, not
    // an enrolled or uncertain-pending privilege, is required.
    let before = std::fs::read(root.join("state")).unwrap();
    assert!(agent.rotate_abandoned_pending(&pending, &proof).is_err());
    assert!(agent
        .rotate_cancelled_ready(&tls::random_id().unwrap(), &pending, &proof)
        .is_err());
    let mut other = proof.clone();
    other.claims.pending.generation = tls::random_id().unwrap();
    assert!(agent
        .rotate_cancelled_ready(&scope, &pending, &other)
        .is_err());
    assert_eq!(std::fs::read(root.join("state")).unwrap(), before);
    let rotation = agent
        .rotate_cancelled_ready(&scope, &pending, &proof)
        .unwrap();
    assert_eq!(rotation.original_pending, pending);
    assert_ne!(rotation.new_device_id, id);
    let reopened = Agent::open(&root).unwrap();
    assert_eq!(
        reopened.inspection().unwrap(),
        AgentEnrollmentInspection::Ready {
            device_id: rotation.new_device_id.clone(),
            rotation: Some(rotation.clone()),
        }
    );
    let changed = std::fs::read(root.join("state")).unwrap();
    assert_eq!(
        reopened
            .rotate_cancelled_ready(&scope, &pending, &proof)
            .unwrap(),
        rotation
    );
    assert_eq!(std::fs::read(root.join("state")).unwrap(), changed);
    assert!(host.overview().unwrap().devices.is_empty());
    assert!(matches!(
        host.invite_exact(&binding, &id, "old", Duration::from_secs(60), true),
        Err(Error::AbandonedEnrollment)
    ));
    assert_eq!(
        host.inspect_enrollment(&binding, &rotation.new_device_id)
            .unwrap()
            .state,
        HostEnrollmentState::Absent
    );
    // No fresh invitation was issued. The next pairing requires its own
    // reviewed action, and the original tombstone survives restart.
    running.stop();
    let reopened_host = Host::open(&host_root).unwrap();
    assert_eq!(
        reopened_host
            .inspect_enrollment(&binding, &id)
            .unwrap()
            .state,
        HostEnrollmentState::Cancelled {
            generation: pending.generation.clone()
        }
    );
    assert!(matches!(
        reopened_host.reconfigure_unpaired(&binding.host_id, "127.0.0.1:0".parse().unwrap()),
        Err(Error::EndpointLocked)
    ));
}

#[test]
fn ready_reset_rejects_even_valid_signed_revocation_of_same_displayed_device() {
    let temp = tempfile::tempdir().unwrap();
    let host = h(&temp.path().join("host"));
    let root = temp.path().join("agent");
    let agent = Agent::init(&root).unwrap();
    let scope = agent.scope_id().unwrap();
    let invitation = invite(&host, &agent);
    let running = Running::start(&host);
    // Another synthetic key, not the Ready local Agent, used this exact
    // invitation. The real Host can revoke that grant; the Ready-reset
    // route must not treat a revocation proof as a local cancellation.
    let alternate_key = zeroize::Zeroizing::new(tls::agent_key().unwrap());
    let mut conn = tls::connect(
        invitation.endpoint,
        tls::client_config(&invitation.host_ca_der, None).unwrap(),
    )
    .unwrap();
    let request = Request::Join {
        version: VERSION,
        host_id: invitation.host_id.clone(),
        device_id: invitation.device_id.clone(),
        secret: invitation.secret.clone(),
        csr: tls::csr(&invitation.device_id, &alternate_key).unwrap(),
    };
    send(&mut conn, &request).unwrap();
    let Reply::Joined { receipt, .. } = receive::<_, Reply>(&mut conn).unwrap() else {
        panic!("fixture join failed");
    };
    let expected = PendingEnrollment {
        device_id: invitation.device_id.clone(),
        host: host.binding().unwrap(),
        generation: invitation.enrollment_generation(),
    };
    host.revoke_enrollment_bound(
        &expected.host,
        &expected.device_id,
        &receipt.client_fingerprint,
    )
    .unwrap();
    let proof = host
        .abandonment_receipt_bound(&expected, Some(&receipt.client_fingerprint))
        .unwrap();
    assert!(proof.validate().is_ok());
    let before = std::fs::read(root.join("state")).unwrap();
    assert!(agent
        .rotate_cancelled_ready(&scope, &expected, &proof)
        .is_err());
    assert!(agent.rotate_abandoned_pending(&expected, &proof).is_err());
    assert_eq!(std::fs::read(root.join("state")).unwrap(), before);
    running.stop();
}

#[test]
fn abandonment_proof_signs_exact_claims_pinned_ca_and_expiry_and_reexports_only_tombstone() {
    let fixture = interrupted(false);
    let pending = &fixture.pending;
    let host = &fixture.host;
    host.cancel_pending_bound(&pending.host, &pending.device_id, &pending.generation)
        .unwrap();
    let proof = host.abandonment_receipt_bound(pending, None).unwrap();
    assert!(proof.validate().is_ok());
    let mut tampered = proof.clone();
    tampered.claims.pending.generation = tls::random_id().unwrap();
    assert!(tampered.validate().is_err());
    tampered = proof.clone();
    tampered.claims.disposition = AbandonmentDisposition::Revoked {
        client_fingerprint: tls::random_id().unwrap(),
        legacy_generation: false,
    };
    assert!(tampered.validate().is_err());
    let other = h(&fixture._temp.path().join("foreign host"));
    let other_server = {
        let _lock = other.store.state_lock().unwrap();
        let state = other.state().unwrap();
        state
            .keys
            .sign_host_proof(&proof.claims.payload().unwrap())
            .unwrap()
            .1
    };
    tampered = proof.clone();
    tampered.host_server_cert_der = other_server;
    assert!(tampered.validate().is_err());
    tampered = proof.clone();
    tampered.claims.expires_at = tampered.claims.issued_at + crate::MAX_ABANDONMENT_SECONDS + 1;
    assert!(tampered.validate().is_err());
    // Synthetic correctly signed but already expired proof from the same
    // exact durable tombstone. New rotation MUST fail. An explicit re-export
    // from the original registry renews only the same signed disposition.
    let expired = {
        let _lock = host.store.state_lock().unwrap();
        let mut state = host.state().unwrap();
        let mut claims = proof.claims.clone();
        let observed = now().unwrap();
        claims.issued_at = observed - 2;
        claims.expires_at = observed - 1;
        let (host_ca_der, host_server_cert_der, signature) = state
            .keys
            .sign_host_proof(&claims.payload().unwrap())
            .unwrap();
        let expired = AbandonmentReceipt {
            claims,
            host_ca_der,
            host_server_cert_der,
            signature,
        };
        state.cancelled[0] = expired.clone();
        host.store.save(&state).unwrap();
        expired
    };
    assert!(expired.validate().is_err());
    let before = std::fs::read(fixture.agent_root.join("state")).unwrap();
    assert!(fixture
        .agent
        .rotate_abandoned_pending(pending, &expired)
        .is_err());
    assert_eq!(
        std::fs::read(fixture.agent_root.join("state")).unwrap(),
        before
    );
    let renewed = host.abandonment_receipt_bound(pending, None).unwrap();
    assert!(renewed.validate().is_ok());
    assert_eq!(renewed.claims.pending, *pending);
    assert_eq!(
        renewed.claims.disposition,
        AbandonmentDisposition::Cancelled
    );
    assert_ne!(renewed.proof_id().unwrap(), expired.proof_id().unwrap());
    let after = std::fs::read(fixture.host_root.join("state")).unwrap();
    assert!(host.abandonment_receipt_bound(pending, None).unwrap() == renewed);
    assert_eq!(
        std::fs::read(fixture.host_root.join("state")).unwrap(),
        after
    );
}

#[test]
fn expired_previously_used_signed_proof_returns_exact_saved_rotation_lineage_without_new_key() {
    let fixture = interrupted(false);
    let host = &fixture.host;
    let pending = &fixture.pending;
    host.cancel_pending_bound(&pending.host, &pending.device_id, &pending.generation)
        .unwrap();
    // Use a short *valid* lifetime to reproduce expiry without waiting for
    // the production ten-minute bound. The real Host signs this exact test
    // artifact and persists it as the tombstone's current proof.
    let short = {
        let _lock = host.store.state_lock().unwrap();
        let mut state = host.state().unwrap();
        let mut claims = state.cancelled[0].claims.clone();
        claims.issued_at = now().unwrap();
        claims.expires_at = claims.issued_at + 5;
        let (host_ca_der, host_server_cert_der, signature) = state
            .keys
            .sign_host_proof(&claims.payload().unwrap())
            .unwrap();
        let proof = AbandonmentReceipt {
            claims,
            host_ca_der,
            host_server_cert_der,
            signature,
        };
        state.cancelled[0] = proof.clone();
        host.store.save(&state).unwrap();
        proof
    };
    let scope = fixture.agent.scope_id().unwrap();
    let original = std::fs::read(fixture.agent_root.join("state")).unwrap();
    assert!(fixture
        .agent
        .rotate_abandoned_pending_exact(&tls::random_id().unwrap(), pending, &short)
        .is_err());
    assert_eq!(
        std::fs::read(fixture.agent_root.join("state")).unwrap(),
        original
    );
    let rotation = fixture
        .agent
        .rotate_abandoned_pending_exact(&scope, pending, &short)
        .unwrap();
    assert_eq!(rotation.proof_id, short.proof_id().unwrap());
    let changed = std::fs::read(fixture.agent_root.join("state")).unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(8);
    while now().unwrap() < short.claims.expires_at {
        assert!(
            std::time::Instant::now() < until,
            "test clock did not advance"
        );
        thread::sleep(Duration::from_millis(50));
    }
    assert!(short.validate().is_err());
    let reopened = Agent::open(&fixture.agent_root).unwrap();
    let inspection = reopened.inspection().unwrap();
    assert_eq!(
        inspection,
        AgentEnrollmentInspection::Ready {
            device_id: rotation.new_device_id.clone(),
            rotation: Some(rotation.clone()),
        }
    );
    assert_eq!(
        reopened
            .rotate_abandoned_pending_exact(&scope, pending, &short)
            .unwrap(),
        rotation
    );
    assert_eq!(
        std::fs::read(fixture.agent_root.join("state")).unwrap(),
        changed
    );
    // A refreshed, differently signed proof is NOT a repeat of the old
    // recorded operation; only a scoped read of the existing lineage may
    // resolve the lost output. Neither proof ever issues a new invitation.
    let renewed = host.abandonment_receipt_bound(pending, None).unwrap();
    assert_ne!(renewed.proof_id().unwrap(), rotation.proof_id);
    assert!(reopened
        .rotate_abandoned_pending_exact(&scope, pending, &renewed)
        .is_err());
    assert_eq!(reopened.inspection().unwrap(), inspection);
    assert_eq!(
        std::fs::read(fixture.agent_root.join("state")).unwrap(),
        changed
    );
    assert!(host.overview().unwrap().devices.is_empty());
}

#[test]
fn offline_legacy_registry_cannot_attest_missing_generation_or_confirm_old_heartbeat() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("host");
    // Fixed literal port: initialization saves configuration without binding.
    let host = Host::init(&root, "fixture", "127.0.0.1:34177".parse().unwrap()).unwrap();
    let pending = PendingEnrollment {
        host: host.binding().unwrap(),
        device_id: tls::random_id().unwrap(),
        generation: tls::random_id().unwrap(),
    };
    let fingerprint = tls::random_id().unwrap();
    let old_epoch = tls::random_id().unwrap();
    {
        let _guard = host.store.state_lock().unwrap();
        let mut state = host.state().unwrap();
        state.epoch = Some(old_epoch.clone());
        state.devices.push(Device {
            id: pending.device_id.clone(),
            name: "fixture".into(),
            capability: Capability::ReadOnly,
            client_fingerprint: fingerprint.clone(),
            revoked: true,
            last_seen: Some(now().unwrap()),
            snapshot: Some(snap()),
            epoch: Some(old_epoch),
            revision: 3,
            issued_enrollment: None,
            abandonment_receipt: None,
        });
        host.store.save(&state).unwrap();
    }
    let host = Host::open(&root).unwrap();
    let before = std::fs::read(root.join("state")).unwrap();
    assert!(matches!(
        host.inspect_enrollment(&pending.host, &pending.device_id)
            .unwrap()
            .state,
        HostEnrollmentState::Revoked {
            generation: None,
            ..
        }
    ));
    assert!(matches!(
        host.abandonment_receipt_bound(&pending, Some(&fingerprint)),
        Err(Error::EnrollmentReceiptUnavailable)
    ));
    assert!(matches!(
        host.heartbeat_checkpoint(&pending.host, &pending.device_id),
        Err(Error::HostNotRunning)
    ));
    assert!(!host.overview().unwrap().devices[0].online);
    assert!(before == std::fs::read(root.join("state")).unwrap());
}

#[test]
fn offline_expired_managed_generation_survives_other_invite_and_address_change() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("host");
    let host = Host::init(&root, "fixture", "127.0.0.1:34177".parse().unwrap()).unwrap();
    let original = host.binding().unwrap();
    host.reconfigure_unpaired_bound(
        &original.host_id,
        original.endpoint,
        "127.0.0.1:34178".parse().unwrap(),
    )
    .unwrap();
    let binding = host.binding().unwrap();
    let device = tls::random_id().unwrap();
    let digest = tls::random_id().unwrap();
    let generation = generation(&digest);
    {
        let _lock = host.store.state_lock().unwrap();
        let mut state = host.state().unwrap();
        let observed = now().unwrap();
        // Deserialize historical record without a provenance flag: safest interpretation.
        state.invited.push(serde_json::from_value(serde_json::json!({
           "device_id":device,"name":"pending","capability":"read_only","digest":digest,"issued_at":observed-2,"expires_at":observed-1
        })).unwrap());
        host.store.save(&state).unwrap();
    }
    assert!(matches!(
        host.reconfigure_unpaired_bound(&binding.host_id, binding.endpoint, original.endpoint),
        Err(Error::EndpointLocked)
    ));
    let other = tls::random_id().unwrap();
    host.invite(&other, "other", Duration::from_secs(60))
        .unwrap();
    assert!(
        matches!(host.inspect_enrollment(&binding, &device).unwrap().state, HostEnrollmentState::Pending{generation:g,active:false,..} if g == generation)
    );
    assert!(matches!(
        host.invite(&device, "old", Duration::from_secs(60)),
        Err(Error::PendingInvitation)
    ));
    assert!(matches!(
        host.revoke(&device),
        Err(Error::PendingInvitation)
    ));
    assert!(
        matches!(host.cancel_pending_bound(&binding,&device,&generation).unwrap().state, HostEnrollmentState::Cancelled{generation:g} if g==generation)
    );
    assert!(matches!(
        host.inspect_enrollment(&binding, &other).unwrap().state,
        HostEnrollmentState::Pending { active: true, .. }
    ));
}

// Strict pre-recovery registry schema, taken from the deployed-format reader.
// These private synthetic fixtures never bind a port or run a network server.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyRegistry {
    version: u16,
    host_id: String,
    name: String,
    endpoint: SocketAddr,
    keys: tls::HostKeys,
    epoch: Option<String>,
    invited: Vec<LegacyPending>,
    devices: Vec<LegacyDevice>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyPending {
    device_id: String,
    name: String,
    capability: Capability,
    digest: String,
    issued_at: u64,
    expires_at: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyDevice {
    id: String,
    name: String,
    capability: Capability,
    client_fingerprint: String,
    revoked: bool,
    last_seen: Option<u64>,
    snapshot: Option<AgentSnapshot>,
    epoch: Option<String>,
    revision: u64,
}

#[test]
fn offline_old_active_writer_refuses_registry_mutations_and_preserves_live_heartbeats() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("host");
    let host = Host::init(&root, "fixture", "127.0.0.1:34177".parse().unwrap()).unwrap();
    let binding = host.binding().unwrap();
    let device = tls::random_id().unwrap();
    let fp = tls::random_id().unwrap();
    let pending_id = tls::random_id().unwrap();
    let pending_digest = tls::random_id().unwrap();
    let pending_gen = generation(&pending_digest);
    let epoch = tls::random_id().unwrap();
    let received = now().unwrap();
    let original;
    let runner;
    {
        let _state = host.store.state_lock().unwrap();
        runner = host.store.lock("run.lock").unwrap();
        let mut legacy = host.store.load::<LegacyRegistry>().unwrap().unwrap();
        legacy.epoch = Some(epoch.clone());
        legacy.invited.push(LegacyPending {
            device_id: pending_id.clone(),
            name: "pending".into(),
            capability: Capability::ReadOnly,
            digest: pending_digest,
            issued_at: received,
            expires_at: received + 60,
        });
        legacy.devices.push(LegacyDevice {
            id: device.clone(),
            name: "paired".into(),
            capability: Capability::ReadOnly,
            client_fingerprint: fp.clone(),
            revoked: false,
            last_seen: Some(received),
            snapshot: Some(snap()),
            epoch: Some(epoch.clone()),
            revision: 3,
        });
        host.store.save(&legacy).unwrap();
        original = std::fs::read(root.join("state")).unwrap();
    }
    let before = host.heartbeat_checkpoint(&binding, &device).unwrap();
    assert!(before.online && !before.receipt_capable);
    let new_id = tls::random_id().unwrap();
    let ttl = Duration::from_secs(60);
    let pending = PendingEnrollment {
        device_id: pending_id.clone(),
        host: binding.clone(),
        generation: pending_gen.clone(),
    };
    assert!(matches!(
        host.invite(&new_id, "new", ttl),
        Err(Error::EnrollmentCapabilityUnavailable)
    ));
    assert!(matches!(
        host.invite_bound(
            &pending_id,
            "replace",
            ttl,
            &binding.host_id,
            binding.endpoint,
            true
        ),
        Err(Error::EnrollmentCapabilityUnavailable)
    ));
    assert!(matches!(
        host.invite_exact(&binding, &new_id, "new", ttl, true),
        Err(Error::EnrollmentCapabilityUnavailable)
    ));
    assert!(matches!(
        host.cancel_pending_bound(&binding, &pending_id, &pending_gen),
        Err(Error::EnrollmentCapabilityUnavailable)
    ));
    assert!(matches!(
        host.abandonment_receipt_bound(&pending, None),
        Err(Error::EnrollmentCapabilityUnavailable)
    ));
    assert!(matches!(
        host.revoke(&pending_id),
        Err(Error::EnrollmentCapabilityUnavailable)
    ));
    assert!(matches!(
        host.revoke(&device),
        Err(Error::EnrollmentCapabilityUnavailable)
    ));
    assert!(matches!(
        host.revoke_bound(&device, &fp),
        Err(Error::EnrollmentCapabilityUnavailable)
    ));
    assert!(matches!(
        host.revoke_bound_at(&device, &fp, &binding.host_id, binding.endpoint),
        Err(Error::EnrollmentCapabilityUnavailable)
    ));
    assert!(matches!(
        host.revoke_enrollment_bound(&binding, &device, &fp),
        Err(Error::EnrollmentCapabilityUnavailable)
    ));
    assert!(matches!(
        host.reconfigure_unpaired_bound(
            &binding.host_id,
            binding.endpoint,
            "127.0.0.1:34178".parse().unwrap()
        ),
        Err(Error::Busy)
    ));
    assert!(original == std::fs::read(root.join("state")).unwrap());
    assert!(host.overview().unwrap().devices[0].online);

    // Model the existing, already authenticated old heartbeat's persistence
    // path in the strict old shape. The old reader must still load, match
    // the fingerprint/epoch and advance the existing row.
    {
        let _state = host.store.state_lock().unwrap();
        let mut legacy = host.store.load::<LegacyRegistry>().unwrap().unwrap();
        assert_eq!(legacy.epoch.as_deref(), Some(epoch.as_str()));
        let row = legacy
            .devices
            .iter_mut()
            .find(|row| row.id == device && row.client_fingerprint == fp && !row.revoked)
            .unwrap();
        row.last_seen = Some(received);
        row.revision += 1;
        host.store.save(&legacy).unwrap();
    }
    let observed = host.heartbeat_checkpoint(&binding, &device).unwrap();
    assert!(observed.advanced_after(&before));
    assert!(host.store.load::<LegacyRegistry>().unwrap().is_some());
    drop(runner);
}

#[test]
fn offline_earlier_receipt_runtime_is_not_current_registry_writer() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("host");
    let host = Host::init(&root, "fixture", "127.0.0.1:34177".parse().unwrap()).unwrap();
    let binding = host.binding().unwrap();
    let epoch = tls::random_id().unwrap();
    let runner;
    {
        let _state = host.store.state_lock().unwrap();
        runner = host.store.lock("run.lock").unwrap();
        let mut state = host.state().unwrap();
        state.epoch = Some(epoch.clone());
        state.receipt_capability_epoch = Some(epoch.clone());
        // Previous D2 process understands receipt metadata but not the new registry.
        host.store.save(&state).unwrap();
    }
    assert!(!host.receipt_capability(&binding).unwrap());
    let before = std::fs::read(root.join("state")).unwrap();
    let id = tls::random_id().unwrap();
    assert!(matches!(
        host.invite_bound(
            &id,
            "fixture",
            Duration::from_secs(60),
            &binding.host_id,
            binding.endpoint,
            true
        ),
        Err(Error::EnrollmentCapabilityUnavailable)
    ));
    assert!(before == std::fs::read(root.join("state")).unwrap());
    // Synthetic explicit stop/reopen by the current runtime, no listener.
    drop(runner);
    let _runner;
    {
        let _state = host.store.state_lock().unwrap();
        _runner = host.store.lock("run.lock").unwrap();
        let mut state = host.state().unwrap();
        let current = tls::random_id().unwrap();
        state.epoch = Some(current.clone());
        state.receipt_capability_epoch = Some(current.clone());
        state.registry_write_epoch = Some(current);
        host.store.save(&state).unwrap();
    }
    assert!(host.receipt_capability(&binding).unwrap());
    host.invite_bound(
        &id,
        "fixture",
        Duration::from_secs(60),
        &binding.host_id,
        binding.endpoint,
        true,
    )
    .unwrap();
    host.invite_bound(
        &id,
        "replacement",
        Duration::from_secs(60),
        &binding.host_id,
        binding.endpoint,
        true,
    )
    .unwrap();
    let state = host.state().unwrap();
    assert!(state.invited[0].manual_replaceable);
}
