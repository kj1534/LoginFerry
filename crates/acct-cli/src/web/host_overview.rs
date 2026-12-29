//! Read-only projection of the explicitly enabled Host registry.
//! No invitation, fingerprint, key, account identity or peer command is exposed.
use super::Response;
use acct_core::paths::Paths;
use acct_peer::{Error, Host, HostOverview};
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

fn unavailable(error: Error) -> Response {
    let (status, reason) = match error {
        Error::NotInitialized => ("503 Service Unavailable", "host_not_initialized"),
        Error::Io(ref e) if e.kind() == std::io::ErrorKind::NotFound => {
            ("503 Service Unavailable", "host_not_initialized")
        }
        Error::Busy => ("409 Conflict", "host_busy"),
        Error::PrivateStorage | Error::State => ("503 Service Unavailable", "host_state_invalid"),
        _ => ("503 Service Unavailable", "host_unavailable"),
    };
    Response::error(status, reason)
}

pub(super) fn read(paths: &Paths) -> Result<Value, Response> {
    let host = Host::open(&paths.data_dir.join("peer-host")).map_err(unavailable)?;
    let overview = host.overview().map_err(unavailable)?;
    let checked_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Response::error("503 Service Unavailable", "host_unavailable"))?
        .as_secs();
    Ok(project(overview, checked_at))
}

fn project(overview: HostOverview, checked_at: u64) -> Value {
    // The Host determines freshness and enrollment. Guard against displaying a
    // stopped Host or a revoked/unreported device as online even if an older
    // snapshot claimed it. Keep non-revoked offline snapshots for inspection,
    // with timestamps and online=false. Never substitute local account data.
    let devices =
        overview
            .devices
            .into_iter()
            .map(|entry| {
                let snapshot = if entry.revoked || entry.last_seen.is_none() {
                    None
                } else {
                    entry.snapshot
                };
                let online = overview.running
                    && !entry.revoked
                    && entry.online
                    && snapshot.is_some()
                    && entry.last_seen.is_some_and(|seen| {
                        checked_at
                            .checked_sub(seen)
                            .is_some_and(|age| age <= acct_peer::FRESH_SECONDS)
                    });
                let snapshot = snapshot.map(|mut s| {
                s.redact_display_fields();
                let privacy = s.display_privacy();
                let accounts = s.accounts.into_iter().map(|a| json!({
                "provider": a.provider, "scope": a.scope, "alias": a.alias, "active": a.active,
                "project_id": a.project_id, "project_name": a.project_name, "location": a.location
            })).collect::<Vec<_>>();
                let provider_errors = s
                    .provider_errors
                    .into_iter()
                    .map(|e| {
                        json!({
                            "provider":e.provider, "code":e.code
                        })
                    })
                    .collect::<Vec<_>>();
                let activities = s.activities.into_iter().map(|a| json!({
                    "harness":a.harness,"state":a.state,"process_count":a.process_count,
                    "managed_busy":a.managed_busy
                })).collect::<Vec<_>>();
                json!({
                    "os":s.os, "arch":s.arch, "acct_version":s.acct_version,
                    "accounts":accounts, "provider_errors":provider_errors, "activities":activities,
                    "privacy":{"hidden_aliases":privacy.hidden_aliases,
                        "hidden_project_ids":privacy.hidden_project_ids,
                        "hidden_project_names":privacy.hidden_project_names,
                        "hidden_locations":privacy.hidden_locations}
                })
            });
                json!({
                    "name":entry.name, "last_seen":entry.last_seen, "online":online,
                    "revoked":entry.revoked, "snapshot":snapshot
                })
            })
            .collect::<Vec<_>>();
    json!({
        "name":overview.name, "endpoint":overview.endpoint, "running":overview.running,
        "checked_at":checked_at, "devices":devices
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use acct_peer::{
        AgentSnapshot, PeerAccount, PeerActivity, PeerActivityState, PeerDevice, PeerErrorCode,
        PeerHarness, PeerProvider, PeerScope, ProviderError,
    };

    fn device(
        name: &str,
        last_seen: Option<u64>,
        online: bool,
        revoked: bool,
        has_snapshot: bool,
    ) -> PeerDevice {
        PeerDevice {
            id: "INTERNAL-DEVICE-ID".into(),
            client_fingerprint: "INTERNAL-FINGERPRINT".into(),
            name: name.into(),
            last_seen,
            online,
            revoked,
            revision: 42,
            snapshot: has_snapshot.then(|| AgentSnapshot {
                os: "windows".into(),
                arch: "x86_64".into(),
                acct_version: "0.4.0".into(),
                activities: vec![
                    PeerActivity {
                        harness: PeerHarness::Codex,
                        state: PeerActivityState::ManagedBusy,
                        process_count: Some(2),
                        managed_busy: Some(true),
                    },
                    PeerActivity {
                        harness: PeerHarness::Agy,
                        state: PeerActivityState::ProcessPresent,
                        process_count: Some(1),
                        managed_busy: None,
                    },
                ],
                accounts: vec![PeerAccount {
                    provider: PeerProvider::Agy,
                    scope: PeerScope::Desktop,
                    alias: "<img src=x onerror=alert(1)>".into(),
                    active: true,
                    project_id: Some("fixture-project".into()),
                    project_name: Some("测试备注".into()),
                    location: Some("eu".into()),
                }],
                provider_errors: vec![ProviderError {
                    provider: PeerProvider::Codex,
                    code: PeerErrorCode::Blocked,
                }],
            }),
        }
    }

    #[test]
    fn projection_keeps_only_read_only_status_and_suppresses_revoked_and_stale_online_claims() {
        let now = 1000;
        let overview = HostOverview {
            host_id: "INTERNAL-HOST-ID".into(),
            name: "fixture host".into(),
            endpoint: "127.0.0.1:32100".parse().unwrap(),
            running: true,
            devices: vec![
                device("fresh", Some(now), true, false, true),
                device("offline", Some(now - 1), false, false, true),
                device("unreported", None, true, false, true),
                device("revoked", Some(now), true, true, true),
                device(
                    "stale",
                    Some(now - acct_peer::FRESH_SECONDS - 1),
                    true,
                    false,
                    true,
                ),
                device("future", Some(now + 1), true, false, true),
            ],
        };
        let projected = project(overview.clone(), now);
        assert_eq!(projected["checked_at"], now);
        assert_eq!(projected["devices"][0]["online"], true);
        let account = &projected["devices"][0]["snapshot"]["accounts"][0];
        assert_eq!(account["provider"], "agy");
        assert_eq!(account["scope"], "desktop");
        assert_eq!(account["alias"], "[隐藏别名 #1]");
        assert_eq!(account["project_name"], acct_peer::HIDDEN_PROJECT_NAME);
        assert_eq!(
            projected["devices"][0]["snapshot"]["privacy"]["hidden_aliases"],
            1
        );
        assert_eq!(
            projected["devices"][0]["snapshot"]["privacy"]["hidden_project_names"],
            1
        );
        assert!(!projected.to_string().contains("测试备注"));
        assert!(!projected.to_string().contains("onerror"));
        assert_eq!(account["location"], "eu");
        assert_eq!(
            projected["devices"][0]["snapshot"]["provider_errors"][0]["code"],
            "blocked"
        );
        assert_eq!(
            projected["devices"][0]["snapshot"]["activities"][0]["state"],
            "managed_busy"
        );
        assert_eq!(
            projected["devices"][0]["snapshot"]["activities"][1]["state"],
            "process_present"
        );
        assert_eq!(
            projected["devices"][0]["snapshot"]["activities"][1]["process_count"],
            1
        );
        for index in 1..=5 {
            assert_eq!(projected["devices"][index]["online"], false);
        }
        assert_eq!(
            projected["devices"][1]["snapshot"]["accounts"][0]["active"],
            true
        );
        assert!(projected["devices"][2]["snapshot"].is_null());
        assert!(projected["devices"][3]["snapshot"].is_null());
        assert!(!projected.to_string().contains("INTERNAL"));
        for field in [
            "fingerprint",
            "revision",
            "host_id",
            "device_id",
            "secret",
            "token",
            "path",
        ] {
            assert!(!projected.to_string().contains(field));
        }
        let stopped = project(
            HostOverview {
                running: false,
                ..overview
            },
            now,
        );
        assert!(stopped["devices"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["online"] == false));
    }
}
