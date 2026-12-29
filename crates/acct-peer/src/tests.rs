use super::*;
use crate::{
    tls,
    wire::{self, receive, send, Failure, Reply, Request, VERSION},
};
use std::{
    io::Write,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

pub(crate) struct Running {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<Result<()>>>,
}
impl Running {
    pub(crate) fn start(host: &Host) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let host2 = host.clone();
        let run = thread::spawn(move || host2.run(&stop2));
        let until = Instant::now() + Duration::from_secs(5);
        while !host.overview().is_ok_and(|v| v.running) {
            if run.is_finished() {
                panic!("host failed to start: {:?}", run.join().unwrap());
            }
            assert!(Instant::now() < until, "host startup timed out");
            thread::sleep(Duration::from_millis(10));
        }
        Self {
            stop,
            thread: Some(run),
        }
    }
    pub(crate) fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        self.thread.take().unwrap().join().unwrap().unwrap();
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
pub(crate) fn h(root: &Path) -> Host {
    Host::init(root, "synthetic-host", "127.0.0.1:0".parse().unwrap()).unwrap()
}
fn agent(root: &Path) -> Agent {
    Agent::init(root).unwrap()
}
pub(crate) fn snap() -> AgentSnapshot {
    AgentSnapshot {
        os: "windows".into(),
        arch: "x86_64".into(),
        acct_version: "0.4.0".into(),
        accounts: vec![PeerAccount {
            provider: PeerProvider::Agy,
            scope: PeerScope::Desktop,
            alias: "fixture-project".into(),
            active: true,
            project_id: Some("fixture".into()),
            project_name: Some(HIDDEN_PROJECT_NAME.into()),
            location: Some("global".into()),
        }],
        provider_errors: vec![ProviderError {
            provider: PeerProvider::Codex,
            code: PeerErrorCode::Blocked,
        }],
        activities: vec![PeerActivity {
            harness: PeerHarness::Codex,
            state: PeerActivityState::ProcessPresent,
            process_count: Some(1),
            managed_busy: None,
        }],
    }
}
pub(crate) fn invite(host: &Host, agent: &Agent) -> Invitation {
    host.invite(
        &agent.identity().unwrap(),
        "fixture-agent",
        Duration::from_secs(60),
    )
    .unwrap()
}
fn raw_join(inv: &Invitation, client_key: &str, requested_id: &str, secret: &str) -> Reply {
    let mut conn = tls::connect(
        inv.endpoint,
        tls::client_config(&inv.host_ca_der, None).unwrap(),
    )
    .unwrap();
    let request = Request::Join {
        version: VERSION,
        host_id: inv.host_id.clone(),
        device_id: requested_id.into(),
        secret: secret.into(),
        csr: tls::csr(requested_id, client_key).unwrap(),
    };
    send(&mut conn, &request).unwrap();
    receive(&mut conn).unwrap()
}
#[test]
fn real_pair_restart_cached_snapshot_and_bound_revoke() {
    let temp = tempfile::tempdir().unwrap();
    let host_root = temp.path().join("h");
    let agent_root = temp.path().join("a");
    let host = h(&host_root);
    let agent = agent(&agent_root);
    let id = agent.identity().unwrap();
    assert_eq!(id, Agent::init(&agent_root).unwrap().identity().unwrap());
    let inv = invite(&host, &agent);
    let run = Running::start(&host);
    let joined = agent.join(&inv).unwrap();
    assert_eq!(joined.device_id, id);
    let before = host.overview().unwrap();
    assert_eq!(joined.host_id, before.host_id);
    assert_eq!(before.devices.len(), 1);
    assert!(!before.devices[0].online);
    assert!(before.devices[0].snapshot.is_none());
    assert!(matches!(agent.join(&inv), Err(Error::AlreadyJoined)));
    let result = agent.poll(snap()).unwrap();
    assert_eq!(result.client_fingerprint, joined.client_fingerprint);
    assert_eq!(result.revision, 1);
    let view = host.overview().unwrap();
    assert!(view.running && view.devices[0].online);
    assert_eq!(view.devices[0].snapshot, Some(snap()));
    assert_eq!(view.devices[0].last_seen, Some(result.received_at));
    assert_eq!(view.devices[0].revision, 1);
    assert!(matches!(
        host.revoke_bound(&id, &tls::random_id().unwrap()),
        Err(Error::Unauthorized)
    ));
    assert!(host.overview().unwrap().devices[0].online);
    assert!(matches!(host.run(&AtomicBool::new(true)), Err(Error::Busy)));
    run.stop();
    let reopened = Host::open(&host_root).unwrap();
    let agent = Agent::open(&agent_root).unwrap();
    let offline = reopened.overview().unwrap();
    assert!(!offline.running && !offline.devices[0].online);
    assert_eq!(offline.devices[0].snapshot, Some(snap()));
    assert_eq!(offline.devices[0].last_seen, Some(result.received_at));
    assert!(agent.poll(snap()).is_err());
    let run = Running::start(&reopened);
    assert!(!reopened.overview().unwrap().devices[0].online);
    assert_eq!(agent.poll(snap()).unwrap().revision, 2);
    assert!(reopened.overview().unwrap().devices[0].online);
    reopened
        .revoke_bound(&id, &joined.client_fingerprint)
        .unwrap();
    assert!(matches!(agent.poll(snap()), Err(Error::Revoked)));
    let revoked = reopened.overview().unwrap();
    assert!(revoked.devices[0].revoked && !revoked.devices[0].online);
    assert!(revoked.devices[0].snapshot.is_none());
    assert_eq!(revoked.devices[0].revision, 2);
    run.stop();
}
#[test]
fn wrong_host_pin_wrong_invite_wrong_identity_and_one_shot_replay() {
    let temp = tempfile::tempdir().unwrap();
    let host = h(&temp.path().join("h"));
    let other_host = h(&temp.path().join("h2"));
    let agent = agent(&temp.path().join("a"));
    let id = agent.identity().unwrap();
    let invitation = invite(&host, &agent);
    let run = Running::start(&host);
    let mut wrong_pin = invitation.clone();
    wrong_pin.endpoint = other_host.overview().unwrap().endpoint;
    let other = Running::start(&other_host);
    assert!(matches!(agent.join(&wrong_pin), Err(Error::Tls)));
    assert!(other_host.overview().unwrap().devices.is_empty());
    let mut wrong = invitation.clone();
    wrong.secret = tls::random_id().unwrap();
    assert!(matches!(agent.join(&wrong), Err(Error::InviteRejected)));
    assert!(host.overview().unwrap().devices.is_empty());
    let attacker_key = tls::agent_key().unwrap();
    let unrelated_id = tls::random_id().unwrap();
    assert!(matches!(
        raw_join(
            &invitation,
            &attacker_key,
            &unrelated_id,
            &invitation.secret
        ),
        Reply::Rejected {
            code: Failure::InviteRejected
        }
    ));
    agent.join(&invitation).unwrap();
    assert!(matches!(
        raw_join(&invitation, &attacker_key, &id, &invitation.secret),
        Reply::Rejected {
            code: Failure::InviteRejected
        }
    ));
    assert_eq!(host.overview().unwrap().devices.len(), 1);
    run.stop();
    other.stop();
}
#[test]
fn actual_tls_requires_registered_certificate_and_fingerprint_bound_device() {
    let temp = tempfile::tempdir().unwrap();
    let host = h(&temp.path().join("h"));
    let first = agent(&temp.path().join("a"));
    let first_inv = invite(&host, &first);
    let other = agent(&temp.path().join("b"));
    let other_inv = invite(&host, &other);
    let run = Running::start(&host);
    first.join(&first_inv).unwrap();
    let id = other.identity().unwrap();
    let key = tls::agent_key().unwrap();
    let Reply::Joined {
        client_cert_der, ..
    } = raw_join(&other_inv, &key, &id, &other_inv.secret)
    else {
        panic!("fixture enrollment failed");
    };
    let heartbeat = Request::Heartbeat {
        version: VERSION,
        host_id: first_inv.host_id.clone(),
        device_id: first.identity().unwrap(),
        snapshot: snap(),
    };
    let mut no_cert = tls::connect(
        first_inv.endpoint,
        tls::client_config(&first_inv.host_ca_der, None).unwrap(),
    )
    .unwrap();
    send(&mut no_cert, &heartbeat).unwrap();
    assert!(matches!(
        receive::<_, Reply>(&mut no_cert).unwrap(),
        Reply::Rejected {
            code: Failure::Unauthorized
        }
    ));
    let mut wrong_cert = tls::connect(
        first_inv.endpoint,
        tls::client_config(&first_inv.host_ca_der, Some((&client_cert_der, &key))).unwrap(),
    )
    .unwrap();
    send(&mut wrong_cert, &heartbeat).unwrap();
    assert!(matches!(
        receive::<_, Reply>(&mut wrong_cert).unwrap(),
        Reply::Rejected {
            code: Failure::Unauthorized
        }
    ));
    assert!(host
        .overview()
        .unwrap()
        .devices
        .iter()
        .all(|v| !v.online && v.snapshot.is_none()));
    // Unknown/foreign CA leaf cannot authenticate, nor impersonate the bound host.
    let foreign = tls::HostKeys::generate("foreign").unwrap();
    let foreign_cert = foreign
        .sign_client(&id, &tls::csr(&id, &key).unwrap())
        .unwrap();
    let foreign_config =
        tls::client_config(&first_inv.host_ca_der, Some((&foreign_cert, &key))).unwrap();
    if let Ok(mut conn) = tls::connect(first_inv.endpoint, foreign_config) {
        let outcome = send(&mut conn, &heartbeat).and_then(|_| receive::<_, Reply>(&mut conn));
        assert!(!matches!(outcome, Ok(Reply::Heartbeat { .. })));
    }
    run.stop();
}
#[test]
fn oversize_and_unknown_operations_do_not_change_registry() {
    let temp = tempfile::tempdir().unwrap();
    let host = h(&temp.path().join("h"));
    let agent = agent(&temp.path().join("a"));
    let inv = invite(&host, &agent);
    let run = Running::start(&host);
    let mut conn = tls::connect(
        inv.endpoint,
        tls::client_config(&inv.host_ca_der, None).unwrap(),
    )
    .unwrap();
    conn.write_all(&((MAX_FRAME + 1) as u32).to_be_bytes())
        .unwrap();
    conn.flush().unwrap();
    assert!(receive::<_, Reply>(&mut conn).is_err());
    let mut conn = tls::connect(
        inv.endpoint,
        tls::client_config(&inv.host_ca_der, None).unwrap(),
    )
    .unwrap();
    let payload = br#"{"operation":"execute","argv":["never"]}"#;
    conn.write_all(&(payload.len() as u32).to_be_bytes())
        .unwrap();
    conn.write_all(payload).unwrap();
    conn.flush().unwrap();
    assert!(receive::<_, Reply>(&mut conn).is_err());
    assert!(host.overview().unwrap().devices.is_empty());
    agent.join(&inv).unwrap();
    let mut bad = snap();
    bad.accounts[0].alias = "x".repeat(129);
    assert!(matches!(agent.poll(bad), Err(Error::InvalidRequest)));
    assert!(host.overview().unwrap().devices[0].snapshot.is_none());
    assert_eq!(agent.poll(snap()).unwrap().revision, 1);
    run.stop();
}
#[test]
fn expiry_invite_reissue_pending_revocation_and_private_bind() {
    let temp = tempfile::tempdir().unwrap();
    for address in [
        "0.0.0.0:34177",
        "8.8.8.8:34177",
        "[::]:34177",
        "[2001:db8::1]:34177",
    ] {
        assert!(matches!(
            Host::init(&temp.path().join("bad"), "bad", address.parse().unwrap()),
            Err(Error::InvalidConfig)
        ));
    }
    assert!(wire::bind_valid("10.0.0.5:34177".parse().unwrap()));
    assert!(wire::bind_valid("[fd00::1]:34177".parse().unwrap()));
    assert!(matches!(
        Host::open(&temp.path().join("missing")),
        Err(Error::NotInitialized)
    ));
    let host = h(&temp.path().join("h"));
    let agent = agent(&temp.path().join("a"));
    let expired = host
        .invite(
            &agent.identity().unwrap(),
            "fixture",
            Duration::from_secs(1),
        )
        .unwrap();
    assert!(format!("{expired:?}").contains("[redacted]"));
    assert!(!format!("{expired:?}").contains(&expired.secret));
    let run = Running::start(&host);
    thread::sleep(Duration::from_millis(1150));
    let key = tls::agent_key().unwrap();
    assert!(matches!(
        raw_join(&expired, &key, &expired.device_id, &expired.secret),
        Reply::Rejected {
            code: Failure::InviteRejected
        }
    ));
    let old = invite(&host, &agent);
    let new = invite(&host, &agent);
    assert!(matches!(
        raw_join(&old, &key, &old.device_id, &old.secret),
        Reply::Rejected {
            code: Failure::InviteRejected
        }
    ));
    host.revoke(&new.device_id).unwrap();
    assert!(matches!(agent.join(&new), Err(Error::InviteRejected)));
    assert!(host.overview().unwrap().devices.is_empty());
    run.stop();
}
#[test]
fn private_store_rejects_wrong_mode_and_persists_no_invite_secret() {
    let temp = tempfile::tempdir().unwrap();
    let host_path = temp.path().join("h");
    let agent_path = temp.path().join("a");
    let host = h(&host_path);
    let agent = agent(&agent_path);
    let inv = invite(&host, &agent);
    let state = std::fs::read(host_path.join("state")).unwrap();
    assert!(!state
        .windows(inv.secret.len())
        .any(|w| w == inv.secret.as_bytes()));
    #[cfg(windows)]
    {
        assert!(!state.windows(14).any(|w| w == b"synthetic-host"));
        // Existing default inherited permissions are not silently rewritten.
        let insecure = temp.path().join("default-permissions");
        std::fs::create_dir(&insecure).unwrap();
        assert!(matches!(Agent::init(&insecure), Err(Error::PrivateStorage)));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&agent_path).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(agent_path.join("state"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        std::fs::set_permissions(&agent_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            Agent::open(&agent_path),
            Err(Error::PrivateStorage)
        ));
    }
}

#[test]
fn only_stopped_unpaired_host_can_rebind_preserving_identity_and_ca() {
    let temp = tempfile::tempdir().unwrap();
    let host = h(&temp.path().join("host"));
    let agent = agent(&temp.path().join("agent"));
    let first = host.binding().unwrap();
    let endpoint = "127.0.0.1:0".parse().unwrap();
    assert!(matches!(
        host.reconfigure_unpaired(&tls::random_id().unwrap(), endpoint),
        Err(Error::Unauthorized)
    ));
    let run = Running::start(&host);
    assert!(matches!(
        host.reconfigure_unpaired(&first.host_id, endpoint),
        Err(Error::Busy)
    ));
    run.stop();
    // A genuinely empty, stopped Host can still rebind without changing
    // the trust anchor or Host identity.
    host.reconfigure_unpaired(&first.host_id, endpoint).unwrap();
    let rebound = host.binding().unwrap();
    assert_eq!(rebound.host_id, first.host_id);
    assert_eq!(rebound.host_fingerprint, first.host_fingerprint);
    assert_eq!(rebound.endpoint.ip(), first.endpoint.ip());
    let old = host
        .invite(
            &agent.identity().unwrap(),
            "fixture",
            Duration::from_secs(1),
        )
        .unwrap();
    assert!(matches!(
        host.reconfigure_unpaired(&first.host_id, endpoint),
        Err(Error::EndpointLocked)
    ));
    thread::sleep(Duration::from_millis(1100));
    let generation = old.enrollment_generation();
    assert!(
        matches!(host.inspect_enrollment(&rebound, &old.device_id).unwrap().state,
            HostEnrollmentState::Pending { generation: g, active: false, .. } if g == generation)
    );
    // Expiry does not cancel the original generation. Its signed cancellation
    // remains tied to this endpoint, so even the tombstone locks the address.
    assert!(matches!(
        host.reconfigure_unpaired(&first.host_id, endpoint),
        Err(Error::EndpointLocked)
    ));
    assert!(matches!(
        host.cancel_pending_bound(&rebound, &old.device_id, &generation).unwrap().state,
        HostEnrollmentState::Cancelled { generation: g } if g == generation
    ));
    assert!(matches!(
        host.reconfigure_unpaired(&first.host_id, endpoint),
        Err(Error::EndpointLocked)
    ));
    assert_eq!(host.binding().unwrap(), rebound);
    let next_agent = Agent::init(&temp.path().join("next-agent")).unwrap();
    let next = invite(&host, &next_agent);
    assert_eq!(next.host_fingerprint, old.host_fingerprint);
    assert_eq!(next.host_id, old.host_id);
    assert_eq!(next.endpoint, rebound.endpoint);
    let run = Running::start(&host);
    let receipt = next_agent.join(&next).unwrap();
    run.stop();
    assert!(matches!(
        host.reconfigure_unpaired(&first.host_id, endpoint),
        Err(Error::EndpointLocked)
    ));
    host.revoke_bound(&receipt.device_id, &receipt.client_fingerprint)
        .unwrap();
    assert!(matches!(
        host.reconfigure_unpaired(&first.host_id, endpoint),
        Err(Error::EndpointLocked)
    ));
    // Loopback opt-in is refused before starting the mDNS daemon.
    assert!(matches!(
        host.run_with_discovery(&AtomicBool::new(true), true),
        Err(Error::InvalidConfig)
    ));
}
#[test]
fn enrollment_lost_reply_is_durable_uncertain_and_not_replayed() {
    let temp = tempfile::tempdir().unwrap();
    let agent_root = temp.path().join("a");
    let agent = agent(&agent_root);
    let device_id = agent.identity().unwrap();
    let host_id = tls::random_id().unwrap();
    let keys = tls::HostKeys::generate(&host_id).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let inv = Invitation {
        version: VERSION,
        host_id,
        endpoint: listener.local_addr().unwrap(),
        host_ca_der: keys.ca_cert.clone(),
        host_fingerprint: tls::cert_fingerprint(&keys.ca_cert).unwrap(),
        device_id,
        expires_at: crate::now().unwrap() + 60,
        secret: tls::random_id().unwrap(),
    };
    let serve = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let mut stream = tls::accept(socket, keys.config().unwrap()).unwrap();
        assert!(matches!(
            receive::<_, Request>(&mut stream).unwrap(),
            Request::Join { .. }
        ));
        // Mimic process death/network loss AFTER the enrollment request arrived.
        // Whether a real Host persisted it is intentionally unknown to Agent.
    });
    assert!(matches!(agent.join(&inv), Err(Error::EnrollmentUncertain)));
    serve.join().unwrap();
    let reopened = Agent::open(&agent_root).unwrap();
    assert!(matches!(
        reopened.join(&inv),
        Err(Error::EnrollmentUncertain)
    ));
    assert!(matches!(
        reopened.poll(snap()),
        Err(Error::EnrollmentUncertain)
    ));
}
#[test]
fn agent_run_retries_same_offline_endpoint_and_stops_on_revocation() {
    let temp = tempfile::tempdir().unwrap();
    let host = h(&temp.path().join("h"));
    let agent = agent(&temp.path().join("a"));
    let inv = invite(&host, &agent);
    let run = Running::start(&host);
    let joined = agent.join(&inv).unwrap();
    run.stop();
    let flag = Arc::new(AtomicBool::new(false));
    let flag2 = flag.clone();
    let agent2 = agent.clone();
    let worker = thread::spawn(move || agent2.run(Duration::from_secs(1), &flag2, || Ok(snap())));
    thread::sleep(Duration::from_millis(100));
    assert!(matches!(agent.poll(snap()), Err(Error::Busy)));
    assert!(!host.overview().unwrap().devices[0].online);
    let run = Running::start(&host);
    let until = Instant::now() + Duration::from_secs(4);
    while !host.overview().unwrap().devices[0].online {
        assert!(Instant::now() < until && !worker.is_finished());
        thread::sleep(Duration::from_millis(25));
    }
    host.revoke_bound(&joined.device_id, &joined.client_fingerprint)
        .unwrap();
    let until = Instant::now() + Duration::from_secs(4);
    while !worker.is_finished() {
        assert!(
            Instant::now() < until,
            "agent must stop after authenticated revocation"
        );
        thread::sleep(Duration::from_millis(25));
    }
    assert!(matches!(worker.join().unwrap(), Err(Error::Revoked)));
    flag.store(true, Ordering::Release);
    run.stop();
}
#[test]
fn roster_projection_rejects_address_paths_or_extra_fields() {
    for sensitive in [
        "name@example.test",
        "C:\\private\\test",
        "https://example.test",
        "test/control",
    ] {
        let mut snapshot = snap();
        snapshot.accounts[0].alias = sensitive.into();
        assert!(matches!(snapshot.validate(), Err(Error::InvalidRequest)));
    }
    let mut value = serde_json::to_value(snap()).unwrap();
    value["accounts"][0]["token"] = serde_json::Value::String("synthetic".into());
    assert!(serde_json::from_value::<AgentSnapshot>(value).is_err());
}

#[test]
fn legacy_heartbeat_privacy_projection_preserves_active_and_never_reexposes_notes() {
    // A genuine pinned loopback heartbeat against an isolated synthetic
    // store, not the user's actual Host/Agent or a provider process.
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("h");
    let host = h(&root);
    let agent = agent(&temp.path().join("a"));
    let invitation = invite(&host, &agent);
    let run = Running::start(&host);
    let joined = agent.join(&invitation).unwrap();
    let mut legacy = snap();
    legacy.accounts[0].alias = "sk-synthetic-alias-canary".into();
    legacy.accounts[0].project_id = Some("0123456789abcdef0123456789abcdef".into());
    legacy.accounts[0].project_name = Some("PRIVATE NOTE CANARY".into());
    legacy.accounts[0].location = Some("unsupported-value-canary".into());
    let mut normal = legacy.accounts[0].clone();
    normal.alias = "ordinary".into();
    normal.active = false;
    normal.project_id = Some("fixture-project".into());
    normal.project_name = None;
    normal.location = Some("eu".into());
    legacy.accounts.push(normal);
    assert!(legacy.validate().is_ok()); // old strict wire allows these labels
    agent.poll(legacy).unwrap();
    let view = host.overview().unwrap();
    let projected = view.devices[0].snapshot.as_ref().unwrap();
    assert_eq!(projected.accounts.len(), 2);
    assert!(projected.accounts[0].active);
    assert!(projected.accounts[0].alias_hidden());
    assert_eq!(projected.accounts[1].alias, "ordinary");
    assert_eq!(
        projected.accounts[0].project_name.as_deref(),
        Some(HIDDEN_PROJECT_NAME)
    );
    assert_eq!(
        projected.display_privacy(),
        DisplayPrivacySummary {
            hidden_aliases: 1,
            hidden_project_ids: 1,
            hidden_project_names: 1,
            hidden_locations: 1
        }
    );
    // The state below belongs solely to the temporary test root. Confirm the
    // newly received legacy note was not persisted in its original form.
    let stored: serde_json::Value = crate::store::Store::open(&root)
        .unwrap()
        .load()
        .unwrap()
        .unwrap();
    let roster = stored["devices"][0]["snapshot"].to_string();
    for canary in [
        "sk-synthetic-alias-canary",
        "0123456789abcdef0123456789abcdef",
        "PRIVATE NOTE CANARY",
        "unsupported-value-canary",
    ] {
        assert!(!roster.contains(canary));
        assert!(!serde_json::to_string(&view).unwrap().contains(canary));
    }
    host.revoke_bound(&joined.device_id, &joined.client_fingerprint)
        .unwrap();
    let revoked = host.overview().unwrap();
    assert!(!revoked.devices[0].online && revoked.devices[0].snapshot.is_none());
    run.stop();
}

#[test]
fn older_snapshot_defaults_activity_unknown_and_duplicate_harness_is_rejected() {
    let mut old = serde_json::to_value(snap()).unwrap();
    old.as_object_mut().unwrap().remove("activities");
    let old: AgentSnapshot = serde_json::from_value(old).unwrap();
    assert!(old.activities.is_empty());
    assert!(old.validate().is_ok());
    let mut duplicate = snap();
    duplicate.activities.push(duplicate.activities[0].clone());
    assert!(matches!(duplicate.validate(), Err(Error::InvalidRequest)));
    let mut unknown = serde_json::to_value(snap()).unwrap();
    unknown["activities"][0]["pid"] = serde_json::Value::from(1);
    assert!(serde_json::from_value::<AgentSnapshot>(unknown).is_err());
}

#[test]
fn concurrent_host_address_cas_and_stale_bound_commands_do_not_dispatch() {
    let temp = tempfile::tempdir().unwrap();
    let host = h(&temp.path().join("h"));
    let before = host.overview().unwrap();
    let old = before.endpoint;
    let first =
        std::net::SocketAddr::new(old.ip(), if old.port() != 34178 { 34178 } else { 34180 });
    let second =
        std::net::SocketAddr::new(old.ip(), if old.port() != 34179 { 34179 } else { 34181 });
    let barrier = Arc::new(std::sync::Barrier::new(3));
    let mut threads = Vec::new();
    for new_endpoint in [first, second] {
        let host = host.clone();
        let id = before.host_id.clone();
        let barrier = barrier.clone();
        threads.push(thread::spawn(move || {
            barrier.wait();
            (
                new_endpoint,
                host.reconfigure_unpaired_bound(&id, old, new_endpoint),
            )
        }));
    }
    barrier.wait();
    let outcomes: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(outcomes.iter().filter(|(_, r)| r.is_ok()).count(), 1);
    assert_eq!(
        outcomes
            .iter()
            .filter(|(_, r)| matches!(r, Err(Error::HostBindingChanged)))
            .count(),
        1
    );
    let winner = outcomes.iter().find(|(_, r)| r.is_ok()).unwrap().0;
    let current = host.overview().unwrap();
    assert_eq!(current.endpoint, winner);
    assert_eq!(current.host_id, before.host_id);
    assert!(!current.running);
    let outsider = tls::random_id().unwrap();
    // The stale run must not start or advertise the NEW endpoint.
    assert!(matches!(
        host.run_bound(&AtomicBool::new(true), true, &before.host_id, old),
        Err(Error::HostBindingChanged)
    ));
    assert!(matches!(
        host.invite_bound(
            &outsider,
            "stale",
            Duration::from_secs(60),
            &before.host_id,
            old,
            false
        ),
        Err(Error::HostBindingChanged)
    ));
    assert!(matches!(
        host.invite_bound(
            &outsider,
            "stopped",
            Duration::from_secs(60),
            &before.host_id,
            winner,
            true
        ),
        Err(Error::HostNotRunning)
    ));
    assert!(matches!(
        host.reconfigure_unpaired_bound(&before.host_id, old, "127.0.0.1:0".parse().unwrap()),
        Err(Error::HostBindingChanged)
    ));
    // The failed bound invitations created no pending record that could block
    // a valid explicit subsequent reconfiguration.
    host.reconfigure_unpaired_bound(&before.host_id, winner, "127.0.0.1:0".parse().unwrap())
        .unwrap();
    assert!(!host.overview().unwrap().running);
}

#[test]
fn bound_run_invite_stop_and_revoke_preserve_exact_host_target() {
    let temp = tempfile::tempdir().unwrap();
    let host = h(&temp.path().join("h"));
    let agent = agent(&temp.path().join("a"));
    let current = host.overview().unwrap();
    let id = agent.identity().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let worker = {
        let host = host.clone();
        let stop = stop.clone();
        let host_id = current.host_id.clone();
        let endpoint = current.endpoint;
        thread::spawn(move || host.run_bound(&stop, false, &host_id, endpoint))
    };
    let until = Instant::now() + Duration::from_secs(5);
    while !host.overview().is_ok_and(|o| o.running) {
        assert!(Instant::now() < until && !worker.is_finished());
        thread::sleep(Duration::from_millis(10));
    }
    let stale_endpoint = std::net::SocketAddr::new(
        current.endpoint.ip(),
        if current.endpoint.port() != 34178 {
            34178
        } else {
            34179
        },
    );
    let wrong_id = tls::random_id().unwrap();
    for (expected_host, expected_endpoint) in [
        (&wrong_id, current.endpoint),
        (&current.host_id, stale_endpoint),
    ] {
        assert!(matches!(
            host.invite_bound(
                &id,
                "fixture",
                Duration::from_secs(60),
                expected_host,
                expected_endpoint,
                true
            ),
            Err(Error::HostBindingChanged)
        ));
    }
    let invite = host
        .invite_bound(
            &id,
            "fixture",
            Duration::from_secs(60),
            &current.host_id,
            current.endpoint,
            true,
        )
        .unwrap();
    let receipt = agent.join(&invite).unwrap();
    assert_eq!(agent.poll(snap()).unwrap().revision, 1);
    assert!(matches!(
        host.revoke_bound_at(
            &id,
            &receipt.client_fingerprint,
            &current.host_id,
            stale_endpoint
        ),
        Err(Error::HostBindingChanged)
    ));
    assert!(matches!(
        host.revoke_bound_at(
            &id,
            &receipt.client_fingerprint,
            &wrong_id,
            current.endpoint
        ),
        Err(Error::HostBindingChanged)
    ));
    assert!(!host.overview().unwrap().devices[0].revoked);
    host.revoke_bound_at(
        &id,
        &receipt.client_fingerprint,
        &current.host_id,
        current.endpoint,
    )
    .unwrap();
    assert!(matches!(agent.poll(snap()), Err(Error::Revoked)));
    stop.store(true, Ordering::Release);
    worker.join().unwrap().unwrap();
    let unpaired = tls::random_id().unwrap();
    assert!(matches!(
        host.invite_bound(
            &unpaired,
            "stopped",
            Duration::from_secs(60),
            &current.host_id,
            current.endpoint,
            true
        ),
        Err(Error::HostNotRunning)
    ));
    let after = host.overview().unwrap();
    assert!(!after.running && !after.devices[0].online && after.devices[0].revoked);
    assert!(after.devices[0].snapshot.is_none());
}

#[test]
fn handshake_half_close_retries_same_pinned_host_after_real_restart() {
    use std::{
        io::Read,
        net::{Shutdown, TcpListener},
    };
    let temp = tempfile::tempdir().unwrap();
    let host = h(&temp.path().join("h"));
    let agent = agent(&temp.path().join("a"));
    let inv = invite(&host, &agent);
    let run = Running::start(&host);
    let joined = agent.join(&inv).unwrap();
    assert_eq!(host.fingerprint().unwrap(), inv.host_fingerprint);
    run.stop();
    // A synthetic transport loses the connection AFTER reading a ClientHello
    // but before returning a TLS certificate. It cannot acquire any roster.
    let broken = TcpListener::bind(inv.endpoint).unwrap();
    broken.set_nonblocking(true).unwrap();
    let sever = thread::spawn(move || {
        let until = Instant::now() + Duration::from_secs(4);
        loop {
            match broken.accept() {
                Ok((mut socket, _)) => {
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut hello = [0u8; 128];
                    assert!(socket.read(&mut hello).unwrap() > 0);
                    socket.shutdown(Shutdown::Both).unwrap();
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < until);
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("synthetic socket: {e}"),
            }
        }
    });
    let flag = Arc::new(AtomicBool::new(false));
    let flag2 = flag.clone();
    let agent2 = agent.clone();
    let worker = thread::spawn(move || agent2.run(Duration::from_secs(1), &flag2, || Ok(snap())));
    sever.join().unwrap();
    assert!(
        !worker.is_finished(),
        "transport failure must not terminate or change enrollment"
    );
    let run = Running::start(&host);
    let until = Instant::now() + Duration::from_secs(5);
    while !host.overview().is_ok_and(|v| v.devices[0].online) {
        assert!(Instant::now() < until && !worker.is_finished());
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(
        host.overview().unwrap().devices[0].client_fingerprint,
        joined.client_fingerprint
    );
    flag.store(true, Ordering::Release);
    worker.join().unwrap().unwrap();
    run.stop();
}

#[test]
fn projection_rejects_known_activity_and_provider_contradictions_without_requiring_optional_evidence(
) {
    for (state, process_count, managed_busy) in [
        (PeerActivityState::ManagedBusy, None, Some(false)),
        (PeerActivityState::ProcessPresent, Some(0), None),
        (PeerActivityState::IdleObserved, Some(1), None),
        (PeerActivityState::IdleObserved, None, Some(true)),
        (PeerActivityState::NotInstalled, Some(2), None),
        (PeerActivityState::NotInstalled, None, Some(true)),
    ] {
        let mut view = snap();
        view.activities[0].state = state;
        view.activities[0].process_count = process_count;
        view.activities[0].managed_busy = managed_busy;
        assert!(matches!(view.validate(), Err(Error::InvalidRequest)));
    }
    let mut unknown = snap();
    unknown.activities[0].state = PeerActivityState::Unknown;
    unknown.activities[0].process_count = None;
    unknown.activities[0].managed_busy = None;
    unknown.validate().unwrap();
    let mut bad = snap();
    bad.accounts[0].scope = PeerScope::Headless;
    assert!(matches!(bad.validate(), Err(Error::InvalidRequest)));
    let mut bad = snap();
    bad.accounts[0].provider = PeerProvider::Codex;
    bad.provider_errors.clear();
    assert!(matches!(bad.validate(), Err(Error::InvalidRequest)));
    let mut bad = snap();
    bad.provider_errors[0].provider = PeerProvider::Agy;
    assert!(matches!(bad.validate(), Err(Error::InvalidRequest)));
}
