//! Explicit management roles; roster projection never transmits provider identities,
//! homes, sessions, credentials, raw errors, or any arbitrary command capability.
use crate::{args, Output};
use acct_core::{app, paths::Paths, redact::redact_text, CoreError};
use acct_peer::{
    display_label_safe, Agent, AgentBinding, AgentEnrollmentInspection, AgentSnapshot, Error, Host,
    Invitation, PeerAccount, PeerActivity, PeerActivityState, PeerErrorCode, PeerHarness,
    PeerProvider, PeerScope, ProviderError, PublicEnrollmentReceipt, HIDDEN_ALIAS_PREFIX,
    HIDDEN_LOCATION, HIDDEN_PROJECT_ID, HIDDEN_PROJECT_NAME, MAX_ACCOUNTS, MAX_FRAME,
};
use acct_protocol::{AccountEntry, AccountProvider, AccountScope};
use serde::Serialize;
use std::{
    io::{self, Read, Write},
    sync::atomic::AtomicBool,
    time::Duration,
};
use zeroize::Zeroizing;

#[derive(Serialize)]
struct AgentIdentity {
    device_id: String,
}

fn peer_error(e: Error) -> CoreError {
    match e {
        Error::ReceiptNotYetValid | Error::ReceiptExpired => CoreError::PreflightBlocked {
            message: e.to_string(),
            details: Some(serde_json::json!({"peer_receipt_time":
                if matches!(e, Error::ReceiptNotYetValid) { "not_yet_valid" } else { "expired" }
            })),
        },
        Error::InvalidConfig | Error::InvalidRequest => CoreError::InvalidArgs(e.to_string()),
        Error::NotInitialized
        | Error::PrivateStorage
        | Error::State
        | Error::AlreadyInitialized => CoreError::InvalidConfig(e.to_string()),
        Error::Io(_) | Error::Tls => CoreError::CommandFailed(e.to_string()),
        _ => CoreError::blocked(e.to_string()),
    }
}

#[derive(Serialize)]
struct ScopedBinding {
    scope_id: String,
    binding: acct_peer::HostBinding,
}
#[derive(Serialize)]
struct ScopedInspection {
    scope_id: String,
    inspection: acct_peer::HostEnrollmentInspection,
}
#[derive(Serialize)]
struct ScopedPublicReceipt {
    scope_id: String,
    receipt: PublicEnrollmentReceipt,
}
#[derive(Serialize)]
struct ScopedAbandonmentReceipt {
    scope_id: String,
    receipt: acct_peer::AbandonmentReceipt,
}
#[derive(Serialize)]
struct ResumedEnrollment {
    scope_id: String,
    binding: AgentBinding,
    generation: String,
}

fn reviewed_scope(actual: String, expected: &str) -> acct_peer::Result<String> {
    if actual != expected {
        return Err(Error::HostBindingChanged);
    }
    Ok(actual)
}

fn emit_invitation(out: Output, invitation: Invitation) -> i32 {
    // Deliberately bypass ordinary JSON redaction only for an explicit
    // confidential invite command. Never use this in diagnostics or logs.
    let mut stdout = io::stdout().lock();
    if serde_json::to_writer(&mut stdout, &invitation).is_err()
        || stdout.write_all(b"\n").is_err()
        || stdout.flush().is_err()
    {
        drop(stdout);
        return out.failure(CoreError::CommandFailed("Could not transfer invitation; inspect the original Host before issuing another. Do not blindly repeat.".into()));
    }
    0
}

pub(super) fn host(paths: &Paths, out: Output, command: args::Host) -> i32 {
    let root = paths.data_dir.join("peer-host");
    match command {
        args::Host::Init { name, listen } => out.result((|| {
            paths.prepare_peer_storage()?;
            Host::init(&root, &name, listen)
                .and_then(|host| host.overview())
                .map_err(peer_error)
        })()),
        args::Host::List => out.result(
            Host::open(&root)
                .and_then(|host| host.overview())
                .map_err(peer_error),
        ),
        args::Host::Reconfigure {
            expect_host_id,
            expect_listen,
            listen,
        } => out.result(
            Host::open(&root)
                .and_then(|host| {
                    host.reconfigure_unpaired_bound(&expect_host_id, expect_listen, listen)?;
                    host.overview()
                })
                .map_err(peer_error),
        ),
        args::Host::Run {
            expect_host_id,
            expect_listen,
            discoverable,
        } => {
            if out.json {
                return out.failure(CoreError::InvalidArgs(
                    "Run the Host in a foreground terminal without --json".into(),
                ));
            }
            match (|| {
                let host = Host::open(&root)?;
                let overview = host.overview()?;
                let expected_id = expect_host_id.as_deref().unwrap_or(&overview.host_id);
                let expected_endpoint = expect_listen.unwrap_or(overview.endpoint);
                eprintln!(
                    "Starting LoginFerry Host at {}. Ctrl+C stops it.",
                    expected_endpoint
                );
                host.run_bound(
                    &AtomicBool::new(false),
                    discoverable,
                    expected_id,
                    expected_endpoint,
                )
            })() {
                Ok(()) => 0,
                Err(error) => out.failure(peer_error(error)),
            }
        }
        args::Host::Binding => out.result(
            Host::open(&root)
                .and_then(|host| {
                    Ok(ScopedBinding {
                        scope_id: host.scope_id()?,
                        binding: host.binding()?,
                    })
                })
                .map_err(peer_error),
        ),
        args::Host::EnrollmentInspect {
            device_id,
            expected,
        } => out.result(
            Host::open(&root)
                .and_then(|host| {
                    let scope_id = reviewed_scope(host.scope_id()?, &expected.expect_scope)?;
                    let inspection = host.inspect_enrollment(&expected.binding(), &device_id)?;
                    Ok(ScopedInspection {
                        scope_id,
                        inspection,
                    })
                })
                .map_err(peer_error),
        ),
        args::Host::EnrollmentReceipt {
            device_id,
            expected,
            generation,
            client_fingerprint,
        } => {
            if !out.json {
                return out.failure(CoreError::InvalidArgs("Use --json explicitly to transfer the original public enrollment receipt over a trusted path".into()));
            }
            out.result(
                Host::open(&root)
                    .and_then(|host| {
                        let scope_id = reviewed_scope(host.scope_id()?, &expected.expect_scope)?;
                        let receipt = host.public_enrollment_receipt_bound(
                            &expected.binding(),
                            &device_id,
                            &generation,
                            &client_fingerprint,
                        )?;
                        Ok(ScopedPublicReceipt { scope_id, receipt })
                    })
                    .map_err(peer_error),
            )
        }
        args::Host::AbandonmentReceipt {
            device_id,
            expected,
            generation,
            client_fingerprint,
        } => {
            if !out.json {
                return out.failure(CoreError::InvalidArgs("Use --json only to transfer the signed original Host abandonment proof over a trusted path".into()));
            }
            out.result(
                Host::open(&root)
                    .and_then(|host| {
                        let scope_id = reviewed_scope(host.scope_id()?, &expected.expect_scope)?;
                        let pending = acct_peer::PendingEnrollment {
                            device_id,
                            host: expected.binding(),
                            generation,
                        };
                        let receipt = host
                            .abandonment_receipt_bound(&pending, client_fingerprint.as_deref())?;
                        Ok(ScopedAbandonmentReceipt { scope_id, receipt })
                    })
                    .map_err(peer_error),
            )
        }
        args::Host::InviteExact {
            device_id,
            name,
            expected,
        } => {
            if !out.json {
                return out.failure(CoreError::InvalidArgs(
                    "Use --json only to transfer the confidential invitation to the selected Agent"
                        .into(),
                ));
            }
            match Host::open(&root).and_then(|host| {
                reviewed_scope(host.scope_id()?, &expected.expect_scope)?;
                host.invite_exact(
                    &expected.binding(),
                    &device_id,
                    &name,
                    Duration::from_secs(600),
                    true,
                )
            }) {
                Ok(invitation) => emit_invitation(out, invitation),
                Err(error) => out.failure(peer_error(error)),
            }
        }
        args::Host::EnrollmentCancel {
            device_id,
            expected,
            generation,
        } => out.result(
            Host::open(&root)
                .and_then(|host| {
                    let scope_id = reviewed_scope(host.scope_id()?, &expected.expect_scope)?;
                    let inspection =
                        host.cancel_pending_bound(&expected.binding(), &device_id, &generation)?;
                    Ok(ScopedInspection {
                        scope_id,
                        inspection,
                    })
                })
                .map_err(peer_error),
        ),
        args::Host::EnrollmentRevoke {
            device_id,
            expected,
            client_fingerprint,
        } => out.result(
            Host::open(&root)
                .and_then(|host| {
                    let scope_id = reviewed_scope(host.scope_id()?, &expected.expect_scope)?;
                    let binding = expected.binding();
                    host.revoke_enrollment_bound(&binding, &device_id, &client_fingerprint)?;
                    // No retry if readback fails: the write may have been applied.
                    let inspection = host
                        .inspect_enrollment(&binding, &device_id)
                        .map_err(|_| Error::EnrollmentUncertain)?;
                    if !matches!(&inspection.state, acct_peer::HostEnrollmentState::Revoked {
                        client_fingerprint: fingerprint, ..
                    } if fingerprint == &client_fingerprint)
                    {
                        return Err(Error::EnrollmentUncertain);
                    }
                    Ok(ScopedInspection {
                        scope_id,
                        inspection,
                    })
                })
                .map_err(peer_error),
        ),
        args::Host::Invite { device_id, name } => {
            if !out.json {
                return out.failure(CoreError::InvalidArgs("Use --json only when transferring this confidential invitation to the intended Agent's stdin.".into()));
            }
            match Host::open(&root).and_then(|h| {
                let current = h.overview()?;
                h.invite_bound(
                    &device_id,
                    &name,
                    Duration::from_secs(600),
                    &current.host_id,
                    current.endpoint,
                    true,
                )
            }) {
                Ok(invitation) => emit_invitation(out, invitation),
                Err(error) => out.failure(peer_error(error)),
            }
        }
        args::Host::Revoke {
            device_id,
            expect_fingerprint,
        } => out.result(
            Host::open(&root)
                .and_then(|h| {
                    let current = h.overview()?;
                    h.revoke_bound_at(
                        &device_id,
                        &expect_fingerprint,
                        &current.host_id,
                        current.endpoint,
                    )?;
                    h.overview()
                })
                .map_err(peer_error),
        ),
    }
}

fn read_invitation(mut input: impl Read) -> Result<Invitation, CoreError> {
    let mut bytes = Zeroizing::new(Vec::new());
    input
        .by_ref()
        .take(MAX_FRAME as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| {
            CoreError::InvalidArgs("Could not read the confidential invitation from stdin".into())
        })?;
    if bytes.len() > MAX_FRAME {
        return Err(CoreError::InvalidArgs("Invitation is too large".into()));
    }
    serde_json::from_slice(&bytes).map_err(|_| {
        CoreError::InvalidArgs(
            "Invalid invitation JSON (expected the full one-time Host invitation)".into(),
        )
    })
}

fn read_public_receipt(mut input: impl Read) -> Result<PublicEnrollmentReceipt, CoreError> {
    let mut bytes = Zeroizing::new(Vec::new());
    input
        .by_ref()
        .take(MAX_FRAME as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| {
            CoreError::InvalidArgs("Could not read the public receipt from stdin".into())
        })?;
    if bytes.len() > MAX_FRAME {
        return Err(CoreError::InvalidArgs(
            "Public enrollment receipt exceeds the allowed size".into(),
        ));
    }
    serde_json::from_slice(&bytes).map_err(|_| CoreError::InvalidArgs(
        "Invalid public enrollment receipt. Supply only the original reviewed Host receipt object".into()))
}

fn read_abandonment(mut input: impl Read) -> Result<acct_peer::AbandonmentReceipt, CoreError> {
    let mut bytes = Zeroizing::new(Vec::new());
    input
        .by_ref()
        .take(MAX_FRAME as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| {
            CoreError::InvalidArgs("Could not read the signed abandonment proof from stdin".into())
        })?;
    if bytes.len() > MAX_FRAME {
        return Err(CoreError::InvalidArgs(
            "Signed abandonment proof exceeds the allowed size".into(),
        ));
    }
    serde_json::from_slice(&bytes).map_err(|_| {
        CoreError::InvalidArgs(
            "Invalid signed Host proof. An unsigned inspection response cannot authorize rotation"
                .into(),
        )
    })
}

pub(super) fn agent(paths: &Paths, out: Output, command: args::Agent) -> i32 {
    let root = paths.data_dir.join("peer-agent");
    match command {
        args::Agent::Discover => out.result(
            Agent::discover(Duration::from_secs(3))
                .map(|hosts| serde_json::json!({"discovered":hosts}))
                .map_err(peer_error),
        ),
        args::Agent::Init => out.result((|| {
            paths.prepare_peer_storage()?;
            let id = Agent::init(&root)
                .and_then(|agent| agent.identity())
                .map_err(peer_error)?;
            Ok(AgentIdentity { device_id: id })
        })()),
        args::Agent::RotateExact{stdin:true,expect_device_id,expect_generation,expected,ready_cancelled}=>out.result((||{
            let agent=Agent::open(&root).map_err(peer_error)?;
            reviewed_scope(agent.scope_id().map_err(peer_error)?,&expected.expect_scope).map_err(peer_error)?;
            let pending=acct_peer::PendingEnrollment{device_id:expect_device_id,host:expected.binding(),generation:expect_generation};
            let observed=agent.inspection().map_err(peer_error)?;
            let exact=match &observed{
                AgentEnrollmentInspection::Joining{pending:local}=>!ready_cancelled && local==&pending,
                AgentEnrollmentInspection::Ready{device_id,..}=>ready_cancelled && device_id==&pending.device_id,
                _=>false,
            };
            if !exact{return Err(peer_error(Error::Unauthorized))}
            let receipt=read_abandonment(io::stdin().lock())?;
            if receipt.claims.pending!=pending{return Err(peer_error(Error::Unauthorized))}
            let rotation=if ready_cancelled {
                agent.rotate_cancelled_ready(&expected.expect_scope,&pending,&receipt)
            }else{
                agent.rotate_abandoned_pending_exact(&expected.expect_scope,&pending,&receipt)
            }.map_err(peer_error)?;
            let result=Agent::inspect_scoped(&root).map_err(|_|peer_error(Error::EnrollmentUncertain))?;
            if result.scope_id!=expected.expect_scope || !matches!(&result.inspection,AgentEnrollmentInspection::Ready{device_id,rotation:Some(lineage)} if device_id==&rotation.new_device_id && lineage==&rotation){
                return Err(peer_error(Error::EnrollmentUncertain))
            }
            Ok(result)
        })()),
        args::Agent::RotateExact{stdin:false,..}=>out.failure(CoreError::InvalidArgs("Pass --stdin for the exact signed Host abandonment proof".into())),
        args::Agent::InitExact {expect_scope} => out.result((||{
            let observed=Agent::inspect_scoped(&root).map_err(peer_error)?;
            reviewed_scope(observed.scope_id,&expect_scope).map_err(peer_error)?;
            if observed.inspection!=AgentEnrollmentInspection::Uninitialized{
                return Err(peer_error(Error::AlreadyInitialized));
            }
            paths.prepare_peer_storage()?;
            let agent=Agent::init_exact(&root,&expect_scope).map_err(peer_error)?;
            let result=Agent::inspect_scoped(&root).map_err(|_|peer_error(Error::EnrollmentUncertain))?;
            let id=agent.identity().map_err(|_|peer_error(Error::EnrollmentUncertain))?;
            if result.scope_id!=expect_scope || result.inspection!=(AgentEnrollmentInspection::Ready{device_id:id,rotation:None}){
                return Err(peer_error(Error::EnrollmentUncertain));
            }
            Ok(result)
        })()),
        args::Agent::JoinExact {stdin:true,expect_scope,expect_device_id} => out.result((||{
            let agent=Agent::open(&root).map_err(peer_error)?;
            reviewed_scope(agent.scope_id().map_err(peer_error)?,&expect_scope).map_err(peer_error)?;
            if agent.identity().map_err(peer_error)?!=expect_device_id {
                return Err(peer_error(Error::Unauthorized));
            }
            let invitation=read_invitation(io::stdin().lock())?;
            let receipt=agent.join_exact(&expect_scope,&expect_device_id,&invitation).map_err(peer_error)?;
            let result=Agent::inspect_scoped(&root).map_err(|_|peer_error(Error::EnrollmentUncertain))?;
            if result.scope_id!=expect_scope || !matches!(&result.inspection,AgentEnrollmentInspection::Joined{binding,..}
                if binding.host_id==receipt.host_id && binding.device_id==receipt.device_id && binding.client_fingerprint==receipt.client_fingerprint &&
                binding.endpoint==invitation.endpoint && binding.host_fingerprint==invitation.host_fingerprint) {
                return Err(peer_error(Error::EnrollmentUncertain));
            }
            Ok(result)
        })()),
        args::Agent::JoinExact {stdin:false,..} => out.failure(CoreError::InvalidArgs("Pass --stdin to transfer the original invitation".into())),
        args::Agent::HeartbeatExact {expect_scope,expected} => out.result((|| {
            let agent=Agent::open(&root).map_err(peer_error)?;
            let scope_id=reviewed_scope(agent.scope_id().map_err(peer_error)?,&expect_scope).map_err(peer_error)?;
            let binding=checked_binding(&agent,&expected,true).map_err(peer_error)?;
            let receipt=agent.poll_bound_exact(&expect_scope,&binding,snapshot(paths)).map_err(peer_error)?;
            Ok(serde_json::json!({"scope_id":scope_id,"receipt":receipt}))
        })()),
        args::Agent::Identity => out.result(
            Agent::open(&root)
                .and_then(|agent| agent.identity())
                .map(|device_id| AgentIdentity { device_id })
                .map_err(peer_error),
        ),
        args::Agent::Binding => out.result(
            Agent::open(&root)
                .and_then(|agent| agent.binding())
                .map_err(peer_error),
        ),
        args::Agent::CheckBinding { expected } => out.result(
            (|| {
                let agent = Agent::open(&root)?;
                checked_binding(&agent, &expected, true)
            })()
            .map_err(peer_error),
        ),
        args::Agent::Inspection => out.result(Agent::inspect_scoped(&root).map_err(peer_error)),
        args::Agent::EnrollmentResume {
            stdin: true,
            expect_scope,
        } => out.result((|| {
            let agent = Agent::open(&root).map_err(peer_error)?;
            let scope_id = reviewed_scope(agent.scope_id().map_err(peer_error)?, &expect_scope)
                .map_err(peer_error)?;
            let receipt = read_public_receipt(io::stdin().lock())?;
            agent.resume_pending_exact(&scope_id, &receipt).map_err(peer_error)?;
            let observed = agent
                .inspection()
                .map_err(|_| peer_error(Error::EnrollmentUncertain))?;
            match observed {
                AgentEnrollmentInspection::Joined {
                    binding,
                    generation: Some(generation),
                    ..
                } if binding == receipt.binding && generation == receipt.generation => {
                    Ok(ResumedEnrollment {
                        scope_id,
                        binding,
                        generation,
                    })
                }
                _ => Err(peer_error(Error::EnrollmentUncertain)),
            }
        })()),
        args::Agent::EnrollmentResume { stdin: false, .. } => out.failure(CoreError::InvalidArgs(
            "Pass --stdin for the reviewed public enrollment receipt".into(),
        )),
        args::Agent::Join { stdin: true } => out.result((|| {
            let invitation = read_invitation(io::stdin().lock())?;
            Agent::open(&root)
                .and_then(|agent| agent.join(&invitation))
                .map_err(peer_error)
        })()),
        args::Agent::Join { stdin: false } => out.failure(CoreError::InvalidArgs(
            "Pass --stdin to supply an invitation confidentially".into(),
        )),
        args::Agent::Run {
            once: true,
            expected,
        } => out.result(
            Agent::open(&root)
                .and_then(|agent| {
                    let binding = checked_binding(&agent, &expected, false)?;
                    agent.poll_bound(&binding, snapshot(paths))
                })
                .map_err(peer_error),
        ),
        args::Agent::Run {
            once: false,
            expected,
        } => {
            if out.json {
                return out.failure(CoreError::InvalidArgs("Use --once for one JSON heartbeat result; otherwise run in a foreground terminal".into()));
            }
            match (|| {
                let agent = Agent::open(&root)?;
                let binding = checked_binding(&agent, &expected, false)?;
                eprintln!("Starting outbound LoginFerry Agent for this user. Ctrl+C stops it.");
                agent.run_bound(
                    &binding,
                    Duration::from_secs(20),
                    &AtomicBool::new(false),
                    || Ok(snapshot(paths)),
                )
            })() {
                Ok(()) => 0,
                Err(error) => out.failure(peer_error(error)),
            }
        }
    }
}

fn checked_binding(
    agent: &Agent,
    expected: &args::AgentExpected,
    required: bool,
) -> acct_peer::Result<AgentBinding> {
    let actual = agent.binding()?;
    match (
        &expected.expect_device_id,
        &expected.expect_host_id,
        expected.expect_endpoint,
        &expected.expect_host_pin,
        &expected.expect_client_fingerprint,
    ) {
        (Some(device), Some(host), Some(endpoint), Some(pin), Some(client)) => {
            if &actual.device_id != device
                || &actual.host_id != host
                || actual.endpoint != endpoint
                || &actual.host_fingerprint != pin
                || &actual.client_fingerprint != client
            {
                return Err(Error::Unauthorized);
            }
        }
        (None, None, None, None, None) if !required => {}
        _ => return Err(Error::InvalidConfig),
    }
    Ok(actual)
}

fn clean(s: &str, limit: usize, private: &[&str]) -> Option<String> {
    (display_label_safe(s, limit) && redact_text(s, private) == s).then(|| s.to_owned())
}

fn project(
    row: &AccountEntry,
    provider: PeerProvider,
    position: usize,
    colliding_label: bool,
) -> Option<PeerAccount> {
    let actual = match row.provider {
        AccountProvider::Codex => PeerProvider::Codex,
        AccountProvider::Agy => PeerProvider::Agy,
    };
    if actual != provider {
        return None;
    }
    let scope = match (provider, row.scope) {
        (_, Some(AccountScope::Desktop)) => PeerScope::Desktop,
        (PeerProvider::Codex, Some(AccountScope::Headless)) => PeerScope::Headless,
        // The existing AGY roster is explicitly the shared AGY login; isolated jobs
        // are not separate account entries here, and AGY omits Codex's scope field.
        (PeerProvider::Agy, None) => PeerScope::Desktop,
        _ => return None,
    };
    let agy = provider == PeerProvider::Agy;
    let private = [
        row.email.as_deref(),
        row.quota_identity.as_deref(),
        row.reauth_identity.as_deref(),
        row.codex_home.as_deref(),
        row.login_save_binding.as_deref(),
        row.project_name.as_deref(),
    ]
    .into_iter()
    .flatten()
    .filter(|s| !s.is_empty())
    .collect::<Vec<_>>();
    let item = PeerAccount {
        provider,
        scope,
        alias: (!colliding_label)
            .then(|| clean(&row.alias, 128, &private))
            .flatten()
            .unwrap_or_else(|| format!("{HIDDEN_ALIAS_PREFIX}{position}]")),
        active: row.active,
        project_id: agy
            .then(|| {
                row.project_id
                    .as_deref()
                    .map(|s| clean(s, 128, &private).unwrap_or_else(|| HIDDEN_PROJECT_ID.into()))
            })
            .flatten(),
        project_name: agy
            .then(|| {
                row.project_name
                    .as_ref()
                    .map(|_| HIDDEN_PROJECT_NAME.into())
            })
            .flatten(),
        location: agy
            .then(|| {
                row.location
                    .as_deref()
                    .map(|s| clean(s, 256, &private).unwrap_or_else(|| HIDDEN_LOCATION.into()))
            })
            .flatten(),
    };
    item.validate().ok().map(|_| item)
}

fn project_provider(rows: &[AccountEntry], provider: PeerProvider) -> Option<Vec<PeerAccount>> {
    let mut positions = [0usize; 2];
    let mut active = [false; 2];
    let mut aliases = std::collections::HashMap::<(usize, String), Vec<&AccountEntry>>::new();
    let key = |row: &AccountEntry| {
        let scope = usize::from(row.scope == Some(AccountScope::Headless));
        let alias = if provider == PeerProvider::Agy || (scope == 1 && cfg!(windows)) {
            row.alias.to_ascii_lowercase()
        } else {
            row.alias.clone()
        };
        (scope, alias)
    };
    let mut mapped = Vec::with_capacity(rows.len());
    for row in rows {
        let k = key(row);
        let scope = k.0;
        let rows_with_label = aliases.entry(k).or_default();
        // A current unsaved Codex workspace can legitimately share a visible
        // email with a saved workspace. A display collision isn't identity.
        // But duplicate observed slot records and multiple active claims are
        // structurally contradictory and must block the provider.
        if (row.active && active[scope])
            || rows_with_label.iter().any(|old| {
                *old == row
                    || row
                        .reauth_identity
                        .as_ref()
                        .filter(|s| !s.is_empty())
                        .is_some_and(|id| old.reauth_identity.as_ref() == Some(id))
            })
        {
            return None;
        }
        active[scope] |= row.active;
        rows_with_label.push(row);
    }
    for row in rows {
        let k = key(row);
        let scope = k.0;
        positions[scope] += 1;
        mapped.push(project(
            row,
            provider,
            positions[scope],
            aliases[&k].len() > 1,
        )?);
    }
    Some(mapped)
}

fn code(error: &CoreError) -> PeerErrorCode {
    match error {
        CoreError::PreflightBlocked { .. }
        | CoreError::RecoveryRequired(_)
        | CoreError::AgyCredentialSessionUnavailable => PeerErrorCode::Blocked,
        CoreError::CredentialInvalid(_) | CoreError::InvalidConfig(_) => PeerErrorCode::Unavailable,
        _ => PeerErrorCode::Failed,
    }
}

fn snapshot(paths: &Paths) -> AgentSnapshot {
    use acct_protocol::maintenance_cli::{CliActivityState as S, CliTool as T};
    let mut snapshot =
        build_snapshot(|p| app::accounts_list_from_disk(paths, p).map(|d| d.accounts));
    snapshot.activities = acct_core::maintenance_cli::activity_snapshot(paths)
        .tools
        .into_iter()
        .map(|a| PeerActivity {
            harness: match a.tool {
                T::Codex => PeerHarness::Codex,
                T::Agy => PeerHarness::Agy,
                T::Pi => PeerHarness::Pi,
            },
            state: match a.state {
                S::ManagedBusy => PeerActivityState::ManagedBusy,
                S::ProcessPresent => PeerActivityState::ProcessPresent,
                S::IdleObserved => PeerActivityState::IdleObserved,
                S::Unknown => PeerActivityState::Unknown,
                S::NotInstalled => PeerActivityState::NotInstalled,
            },
            process_count: a.process_count,
            managed_busy: a.managed_busy,
        })
        .collect();
    // The added activity fields also count against the transport frame bound.
    // If the combined snapshot is too large, omit entire over-limit rosters
    // with explicit blocked provider status, never send an incomplete roster
    // as though it were a complete successful observation.
    for provider in [PeerProvider::Agy, PeerProvider::Codex] {
        if snapshot.validate().is_ok() {
            break;
        }
        let old = snapshot.accounts.len();
        snapshot.accounts.retain(|a| a.provider != provider);
        if old != snapshot.accounts.len()
            && !snapshot
                .provider_errors
                .iter()
                .any(|e| e.provider == provider)
        {
            snapshot.provider_errors.push(ProviderError {
                provider,
                code: PeerErrorCode::Blocked,
            });
        }
    }
    if snapshot.validate().is_err() {
        // Unexpected activity metadata is unknown, not a reason to terminate
        // an otherwise valid enrolled agent or send contradictory claims.
        snapshot.activities.clear();
    }
    snapshot
}

fn build_snapshot(
    mut list: impl FnMut(AccountProvider) -> Result<Vec<AccountEntry>, CoreError>,
) -> AgentSnapshot {
    let mut snap = AgentSnapshot {
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        acct_version: env!("CARGO_PKG_VERSION").into(),
        accounts: vec![],
        provider_errors: vec![],
        activities: vec![],
    };
    for (provider, peer) in [
        (AccountProvider::Codex, PeerProvider::Codex),
        (AccountProvider::Agy, PeerProvider::Agy),
    ] {
        match list(provider) {
            Ok(rows) => {
                let start = snap.accounts.len();
                // Capacity or contradictory roster structure blocks the group;
                // private display values instead receive explicit markers.
                let mapped = (rows.len() <= MAX_ACCOUNTS - start)
                    .then(|| project_provider(&rows, peer))
                    .flatten();
                let Some(mapped) = mapped else {
                    snap.provider_errors.push(ProviderError {
                        provider: peer,
                        code: PeerErrorCode::Blocked,
                    });
                    continue;
                };
                snap.accounts.extend(mapped);
                snap.redact_display_fields();
                if snap.validate().is_err() {
                    snap.accounts.truncate(start);
                    snap.provider_errors.push(ProviderError {
                        provider: peer,
                        code: PeerErrorCode::Blocked,
                    });
                }
            }
            Err(error) => snap.provider_errors.push(ProviderError {
                provider: peer,
                code: code(&error),
            }),
        }
    }
    snap
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(provider: AccountProvider) -> AccountEntry {
        serde_json::from_value(serde_json::json!({
            "provider": provider, "alias":"fixture", "scope": "desktop", "active": true,
            "email":"must-not-transmit@example.invalid", "quota_identity":"private-id",
            "reauth_identity":"private-grant", "codex_home":"private-path",
            "login_save_binding":"private-binding", "project_id":"test-project",
            "project_name":"local-note", "location":"eu"
        }))
        .unwrap()
    }
    #[test]
    fn signed_abandonment_input_rejects_unsigned_inspection_and_unknown_fields_without_echo() {
        let unsigned = br#"{"host":{},"device_id":"CANARY_PROOF","state":{"state":"absent"}}"#;
        let error = read_abandonment(unsigned.as_slice())
            .err()
            .expect("unsigned inspection rejected");
        assert!(!error.to_string().contains("CANARY_PROOF"));
        assert!(read_abandonment(&vec![b'x'; MAX_FRAME + 1][..]).is_err());
    }

    #[test]
    fn public_receipt_input_is_bounded_and_strict_and_scope_comparison_never_falls_back() {
        let id = "a".repeat(64);
        let fixture = serde_json::json!({
            "binding":{"device_id":id,"host_id":id,"endpoint":"127.0.0.1:34177",
              "host_fingerprint":id,"client_fingerprint":id},
            "generation":id,"host_ca_der":"public-fixture-ca","client_cert_der":"public-fixture-client",
            "exported_at":1,"host_server_cert_der":"synthetic-host","signature":"synthetic-proof"
        });
        // This only tests the boundary parser, not cryptographic validity.
        assert!(read_public_receipt(fixture.to_string().as_bytes()).is_ok());
        let mut malicious = fixture;
        malicious["private_key"] = serde_json::json!("CANARY_FIXTURE");
        let error = read_public_receipt(malicious.to_string().as_bytes())
            .err()
            .unwrap();
        assert!(!error.to_string().contains("CANARY_FIXTURE"));
        assert!(read_public_receipt(&vec![b'x'; MAX_FRAME + 1][..]).is_err());
        assert!(reviewed_scope(id.clone(), &id).is_ok());
        assert!(reviewed_scope(id, "different").is_err());
    }

    #[test]
    fn projection_excludes_private_fields_and_independent_errors() {
        let snapshot = build_snapshot(|provider| {
            if provider == AccountProvider::Codex {
                Ok(vec![row(provider)])
            } else {
                Err(CoreError::blocked("private provider failure"))
            }
        });
        assert!(snapshot.validate().is_ok());
        assert_eq!(snapshot.accounts.len(), 1);
        assert_eq!(snapshot.provider_errors[0].provider, PeerProvider::Agy);
        let text = serde_json::to_string(&snapshot).unwrap();
        for secret in [
            "must-not-transmit",
            "private-id",
            "private-grant",
            "private-path",
            "private-binding",
            "private provider failure",
            "test-project",
        ] {
            assert!(!text.contains(secret));
        }
    }
    #[test]
    fn oversized_provider_is_explicitly_blocked_not_partial() {
        let snap = build_snapshot(|p| {
            Ok(if p == AccountProvider::Codex {
                (0..MAX_ACCOUNTS + 1).map(|_| row(p)).collect()
            } else {
                vec![row(p)]
            })
        });
        assert_eq!(snap.accounts.len(), 1);
        assert_eq!(snap.accounts[0].project_id.as_deref(), Some("test-project"));
        assert_eq!(snap.provider_errors[0].code, PeerErrorCode::Blocked);
        assert!(snap.validate().is_ok());
    }

    #[test]
    fn private_email_and_unshareable_fields_do_not_block_other_rows() {
        let build = || {
            build_snapshot(|provider| {
                let mut current = row(provider);
                current.alias = "default-account@example.invalid".into();
                current.email = Some(current.alias.clone());
                let mut normal = row(provider);
                normal.active = false;
                normal.alias = "safe research".into();
                let mut reserved = row(provider);
                reserved.active = false;
                reserved.alias = format!("{HIDDEN_ALIAS_PREFIX}1]");
                let mut identity = row(provider);
                identity.active = false;
                identity.alias = "private-grant".into();
                let mut secret = row(provider);
                secret.active = false;
                secret.alias = "0123456789abcdef0123456789abcdef".into();
                if provider == AccountProvider::Agy {
                    current.project_id = Some("/private/path/canary".into());
                    current.project_name = Some("SENSITIVE-PROJECT-CANARY".into());
                    current.location = Some("sk-synthetic-credential".into());
                }
                Ok(vec![current, normal, reserved, identity, secret])
            })
        };
        let snap = build();
        assert_eq!(snap, build());
        assert_eq!(snap.accounts.len(), 10);
        assert!(snap.provider_errors.is_empty());
        assert!(snap.validate().is_ok());
        assert_eq!(snap.accounts[0].alias, "[隐藏别名 #1]");
        assert!(snap.accounts[0].active);
        assert_eq!(snap.accounts[1].alias, "safe research");
        assert_eq!(snap.accounts[2].alias, "[隐藏别名 #3]");
        assert_eq!(snap.accounts[3].alias, "[隐藏别名 #4]");
        assert_eq!(snap.accounts[4].alias, "[隐藏别名 #5]");
        assert_eq!(snap.accounts[5].alias, "[隐藏别名 #1]");
        assert!(snap.accounts[5].active);
        assert_eq!(
            snap.accounts[5].project_id.as_deref(),
            Some(HIDDEN_PROJECT_ID)
        );
        assert_eq!(
            snap.accounts[5].project_name.as_deref(),
            Some(HIDDEN_PROJECT_NAME)
        );
        assert_eq!(snap.accounts[5].location.as_deref(), Some(HIDDEN_LOCATION));
        let privacy = snap.display_privacy();
        assert_eq!(privacy.hidden_aliases, 8);
        assert_eq!(privacy.hidden_project_names, 5);
        assert_eq!(privacy.hidden_project_ids, 1);
        assert_eq!(privacy.hidden_locations, 1);
        let encoded = serde_json::to_string(&snap).unwrap();
        for secret in [
            "default-account@example.invalid",
            "SENSITIVE-PROJECT-CANARY",
            "private-grant",
            "0123456789abcdef0123456789abcdef",
            "/private/path/canary",
            "sk-synthetic-credential",
            "local-note",
        ] {
            assert!(
                !encoded.contains(secret),
                "private synthetic value crossed display boundary"
            );
        }
        // The version-1 wire has not acquired additional fields, which would
        // break the existing strict decoder on an older Host.
        let v = serde_json::to_value(&snap).unwrap();
        assert_eq!(v.as_object().unwrap().len(), 5); // activity omitted
        assert_eq!(v["accounts"][0].as_object().unwrap().len(), 7);
        let mut replay = snap.clone();
        replay.redact_display_fields();
        assert_eq!(replay, snap);
    }

    #[test]
    fn contradictory_source_rows_block_only_their_provider() {
        for duplicate_active in [false, true] {
            let snap = build_snapshot(|p| {
                let first = row(p);
                if p == AccountProvider::Codex {
                    let mut second = first.clone();
                    if duplicate_active {
                        second.alias = "different".into();
                    } else {
                        second.active = false;
                    }
                    Ok(vec![first, second])
                } else {
                    Ok(vec![first])
                }
            });
            assert_eq!(snap.accounts.len(), 1);
            assert_eq!(snap.accounts[0].provider, PeerProvider::Agy);
            assert_eq!(
                snap.provider_errors,
                vec![ProviderError {
                    provider: PeerProvider::Codex,
                    code: PeerErrorCode::Blocked
                }]
            );
            assert!(snap.validate().is_ok());
        }
    }

    #[test]
    fn same_email_two_workspaces_keep_distinct_read_only_rows() {
        let snap = build_snapshot(|p| {
            if p == AccountProvider::Agy {
                return Ok(vec![]);
            }
            let mut saved = row(p);
            saved.alias = "same-email@example.invalid".into();
            saved.active = false;
            saved.quota_identity = Some("fixture-workspace-one".into());
            let mut unsaved = saved.clone();
            unsaved.active = true;
            unsaved.quota_identity = Some("fixture-workspace-two".into());
            unsaved.reauth_identity = None;
            Ok(vec![saved, unsaved])
        });
        assert!(snap.provider_errors.is_empty());
        assert_eq!(snap.accounts.len(), 2);
        assert_eq!(snap.accounts[0].alias, "[隐藏别名 #1]");
        assert_eq!(snap.accounts[1].alias, "[隐藏别名 #2]");
        assert!(!snap.accounts[0].active && snap.accounts[1].active);
        assert!(!serde_json::to_string(&snap).unwrap().contains("same-email"));
    }
    #[test]
    fn oversized_or_invalid_invitation_is_rejected_without_echo() {
        let invalid = format!("{{\"secret\":\"{}\"}}", "x".repeat(MAX_FRAME));
        assert!(read_invitation(invalid.as_bytes()).is_err());
        assert!(read_invitation(b"{\"secret\":\"private-input\"}".as_slice()).is_err());
    }
}
