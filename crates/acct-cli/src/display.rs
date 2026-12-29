use chrono::{DateTime, Local, TimeDelta};
use serde_json::Value;

pub fn show(command: &str, data: &Value) {
    match command {
        "status" => status(data),
        "device" => table(
            ["Capability", "Version"],
            [
                ["acct".into(), cell(&data["cli_version"])],
                [
                    "Independent provider reads".into(),
                    cell(&data["independent_providers"]),
                ],
                [
                    "Codex switch intent".into(),
                    cell(&data["codex_switch_intent"]),
                ],
                ["AGY switch intent".into(), cell(&data["agy_switch_intent"])],
                [
                    "Recovery inspection/apply".into(),
                    cell(&data["recovery_inspection"]),
                ],
                [
                    "Codex desktop resume lease".into(),
                    cell(&data["codex_resume_lease"]),
                ],
            ],
        ),
        "recovery" => recovery(data),
        "activity" => table(
            ["CLI", "Observed activity", "Processes", "Managed busy"],
            items(&data["tools"]).map(|row| {
                [
                    cell(&row["tool"]),
                    cell(&row["state"]),
                    cell(&row["process_count"]),
                    cell(&row["managed_busy"]),
                ]
            }),
        ),
        "maintenance" => {
            println!(
                "CLI: {}  Version: {}",
                cell(&data["tool"]),
                cell(&data["version"])
            );
            if data["changed"].is_boolean() {
                println!(
                    "Previous version: {}  Changed: {}",
                    cell(&data["previous_version"]),
                    cell(&data["changed"])
                );
            } else {
                println!(
                    "Install source: {}  Update: {}",
                    cell(&data["install_source"]),
                    cell(&data["update_method"])
                );
                println!("Observed activity: {}", cell(&data["activity"]["state"]));
                if data["reason"].is_string() {
                    println!("{}", cell(&data["reason"]));
                }
                if data["reviewed_binding"].is_string() {
                    println!(
                        "Review the installation and activity before using the exact --confirm binding from --json."
                    );
                }
            }
        }
        "credentials" if data["targets"].is_array() => {
            println!("Saved recovery targets only; current active login: UNKNOWN. This list is not a live account roster.");
            if data["targets"]
                .as_array()
                .is_some_and(|rows| rows.is_empty())
            {
                println!("No saved repair targets were returned; this does not establish that there are no accounts or active login.");
            }
            table(
                [
                    "Saved account",
                    "Route",
                    "Project",
                    "Region",
                    "Saved health",
                    "Eligible",
                    "Reason",
                    "Exact slot",
                ],
                items(&data["targets"]).map(|row| {
                    [
                        cell(&row["alias"]),
                        cell(&row["auth_method"]),
                        cell(&row["project_id"]),
                        cell(&row["location"]),
                        cell(&row["health"]),
                        cell(&row["eligible"]),
                        cell(&row["reason"]),
                        cell(&row["credential_id"]),
                    ]
                }),
            );
            println!("Select the exact intended saved slot; no target is selected automatically.");
            println!(
                "Review: acct --json credentials agy-repair-prepare --credential <exact-slot>"
            );
            println!("After checking the preview and closing AGY Desktop and CLI: acct credentials agy-repair-apply --confirm <reviewed_binding>");
            println!("Use the returned confirmation within its expires_at (Unix timestamp; normally 5 minutes). If expired, prepare again. --force-stop-external does not resolve a credential conflict.");
        }
        "credentials" if data["target"].is_object() => {
            let target = &data["target"];
            println!(
                "Selected: {}  Route: {}  Project: {}  Region: {}",
                cell(&target["alias"]),
                cell(&target["auth_method"]),
                cell(&target["project_id"]),
                cell(&target["location"])
            );
            if data["restored"].is_boolean() {
                println!(
                    "Repair confirmed: {}  Preserved outgoing grants: {}",
                    cell(&data["restored"]),
                    cell(&data["archived_sources"])
                );
            } else {
                println!(
                    "Review the conflict and selected saved grant; use the exact single-use --confirm value from --json only after explicit approval."
                );
                println!(
                    "Expires at (Unix timestamp): {}. If expired, prepare a fresh preview.",
                    cell(&data["expires_at"])
                );
                println!("Apply: acct credentials agy-repair-apply --confirm <reviewed_binding returned by JSON prepare>");
                println!(
                    "All AGY applications must be closed. Conflicting outgoing grants are preserved; no automatic authentication will run. --force-stop-external is not a conflict repair."
                );
                for conflict in items(&data["conflicts"]) {
                    println!(
                        "{} / {}: {}",
                        cell(&conflict["left"]),
                        cell(&conflict["right"]),
                        cell(&conflict["reasons"])
                    );
                }
            }
        }
        "credentials" => {
            println!(
                "AGY: {}  Layout: {}",
                cell(&data["agy_version"]),
                cell(&data["layout_state"])
            );
            println!("Recommended action: {}", cell(&data["recommended_action"]));
            println!(
                "Legacy native grant conversion verified: {}",
                cell(&data["legacy_conversion_verified"])
            );
            table(
                ["Saved account", "Billing", "Route metadata"],
                items(&data["saved_slots"]).map(|row| {
                    [
                        cell(&row["alias"]),
                        cell(&row["billing"]),
                        cell(&row["route"]),
                    ]
                }),
            );
        }
        "host" => {
            if data["scope_id"].is_string() {
                println!("Peer store scope: {}", cell(&data["scope_id"]));
                if data["binding"].is_object() {
                    peer_binding(&data["binding"]);
                    println!("Local Host identity only; listener status not checked.");
                } else if data["inspection"].is_object() {
                    let inspection = &data["inspection"];
                    peer_binding(&inspection["host"]);
                    println!("Device: {}", cell(&inspection["device_id"]));
                    let state = &inspection["state"];
                    match state["state"].as_str() {
                        Some("absent") => println!("No enrollment or invitation found in this exact Host registry."),
                        Some("pending") => println!("Invitation generation: {} | active: {} | expires (UTC seconds): {}", cell(&state["generation"]),yes(&state["active"]),cell(&state["expires_at"])),
                        Some("enrolled") => println!("Enrolled certificate fingerprint: {} | generation: {} | original public receipt: {} | registry revision: {}. A current heartbeat has not been checked.", cell(&state["client_fingerprint"]),cell(&state["generation"]),cell(&state["public_receipt"]),cell(&state["revision"])),
                        Some("cancelled") => println!("Cancelled permanently; exact invitation generation: {}. A fresh invitation for the old device must not be issued.",cell(&state["generation"])),
                        Some("revoked") => println!("Revoked certificate fingerprint: {} | generation: {} | registry revision: {}", cell(&state["client_fingerprint"]),cell(&state["generation"]),cell(&state["revision"])),
                        _ => println!("Unknown enrollment state. Do not issue a replacement invitation based on this result."),
                    }
                } else {
                    println!(
                        "Use explicit JSON receipt export only through the trusted recovery path."
                    );
                }
                return;
            }
            println!(
                "Host: {} ({})",
                cell(&data["name"]),
                cell(&data["endpoint"])
            );
            println!(
                "Listener: {}",
                if data["running"] == true {
                    "running"
                } else {
                    "stopped"
                }
            );
            table(
                [
                    "Device",
                    "State",
                    "Last heartbeat (UTC seconds)",
                    "OS",
                    "CLI",
                ],
                items(&data["devices"]).map(|row| {
                    [
                        cell(&row["name"]),
                        if row["revoked"] == true {
                            "revoked".into()
                        } else if row["online"] == true {
                            "recent heartbeat".into()
                        } else {
                            "offline / not verified".into()
                        },
                        cell(&row["last_seen"]),
                        cell(&row["snapshot"]["os"]),
                        cell(&row["snapshot"]["acct_version"]),
                    ]
                }),
            );
            println!("Use --json for full device IDs and read-only snapshots.");
        }
        "agent" => {
            if data["scope_id"].is_string() {
                println!("Peer store scope: {}", cell(&data["scope_id"]));
                if data["receipt"]["received_at"].is_u64() {
                    println!("Heartbeat accepted for {}. One snapshot only; persistent connectivity has not been established.",cell(&data["receipt"]["device_id"]));
                    return;
                }
                if data["binding"].is_object() {
                    peer_binding(&data["binding"]);
                    println!("Saved matching enrollment generation: {}. No heartbeat sent; connectivity is not yet confirmed.",cell(&data["generation"]));
                } else {
                    let inspection = &data["inspection"];
                    match inspection["state"].as_str() {
                        Some("uninitialized") => println!("No local Agent identity in this store. Initialization has not been performed."),
                        Some("ready") => {
                            println!("Unpaired local Agent ID: {}",cell(&inspection["device_id"]));
                            if inspection["rotation"].is_object() {
                                println!("Original peer identity retired; rotation receipt ID: {}. No new invitation issued.",cell(&inspection["rotation"]["proof_id"]));
                            }
                        },
                        Some("joining") => {
                            let pending=&inspection["pending"];
                            println!("Pending Agent ID: {} | invitation generation: {}",cell(&pending["device_id"]),cell(&pending["generation"]));
                            peer_binding(&pending["host"]);
                            println!("Enrollment outcome is uncertain. Inspect the original trusted Host registry before further enrollment. If the original certificate is available, recover that exact public receipt; do not issue another invitation automatically.");
                        }
                        Some("legacy_joining") => println!("Legacy pending Agent ID: {} | original Host ID only: {}. Endpoint or pin could not be established. Do not infer the binding or rotate this identity. Inspect the original trusted Host and seek explicit recovery.",cell(&inspection["device_id"]),cell(&inspection["host_id"])),
                        Some("joined") => {
                            peer_binding(&inspection["binding"]);
                            println!("Saved enrollment generation: {}. Connectivity not checked.",cell(&inspection["generation"]));
                            if inspection["host_verification_pending"]==true {
                                println!("The original public certificate was restored locally; verify it with an explicit Host-authenticated heartbeat before calling this Agent connected.");
                            }
                        }
                        _ => println!("Unknown enrollment state. Do not retry until the original store is inspected."),
                    }
                }
                return;
            }
            if data["discovered"].is_array() {
                println!(
                    "Unverified local-network discovery. Confirm the Host and obtain its one-time invitation separately."
                );
                table(
                    ["Host ID", "Address", "Protocol"],
                    items(&data["discovered"]).map(|row| {
                        [
                            cell(&row["host_id"]),
                            cell(&row["endpoint"]),
                            cell(&row["protocol_version"]),
                        ]
                    }),
                );
            } else if data["received_at"].is_u64() {
                println!(
                    "Heartbeat accepted for {}. One snapshot only.",
                    cell(&data["device_id"])
                );
            } else if data["host_id"].is_string() {
                println!(
                    "Paired with Host {}. Run acct agent run to stay connected.",
                    cell(&data["host_id"])
                );
            } else {
                println!("Agent device ID: {}", cell(&data["device_id"]));
            }
        }
        "quota" => quota(data, Local::now()),
        "switch-intent" => switch_intent(data),
        "batch-switch" => {
            let b = &data["binding"];
            println!(
                "Codex {}: {} -> {}",
                cell(&b["to"]["scope"]),
                cell(&b["from"]["alias"]),
                cell(&b["to"]["alias"])
            );
            if data["committed"] == true {
                println!("Confirmed by this device.");
            } else {
                println!(
                    "Prepared only. After checking the selection, confirm on this device within 5 minutes:"
                );
                println!(
                    "acct batch-switch commit --confirm {}",
                    cell(&data["confirmation"])
                );
            }
        }
        "doctor" => table(
            ["Check", "Status", "Message"],
            items(&data["checks"]).map(|row| {
                [
                    cell(&row["check"]),
                    cell(&row["status"]),
                    cell(&row["message"]),
                ]
            }),
        ),
        "warmup" => {
            let now = Local::now();
            table(
                ["Account", "5h left", "7d left", "Error"],
                items(&data["results"]).map(|row| {
                    let [five_hour, seven_day] = codex_windows(&row["windows"], now);
                    [cell(&row["alias"]), five_hour, seven_day, failure(row)]
                }),
            );
        }
        "jobs" if data["released"] == true && data["review_binding"].is_string() => {
            println!("Reviewed Codex desktop lease release completed. This does not verify the previous turn succeeded or establish the current lease state.");
            println!("Inspect again using the original --data-dir and --codex-home values. Never submit the uncertain turn again.");
        }
        "jobs" if data["can_release"].is_boolean() && data["state"].is_string() => {
            for line in resume_lease_lines(data) {
                println!("{line}");
            }
        }
        "jobs" if data["candidates"].is_array() => {
            table(
                [
                    "Thread",
                    "Interrupted turn",
                    "Folder",
                    "Interrupted at",
                    "Confirmation",
                ],
                items(&data["candidates"]).map(|r| {
                    [
                        cell(&r["thread_id"]),
                        cell(&r["turn_id"]),
                        cell(&r["cwd"]),
                        cell(&r["interrupted_at"]),
                        cell(&r["confirmation"]),
                    ]
                }),
            );
            if data["skipped"].is_array() {
                table(
                    ["Thread", "Cannot continue"],
                    items(&data["skipped"]).map(|r| [cell(&r["thread_id"]), cell(&r["reason"])]),
                );
            }
        }
        "jobs" if data["confirmed"].is_boolean() => {
            println!("{}", resume_dispatch_line(data));
            if data["grant_release_eligible"] == false && data["dispatch_state"] != "not_started" {
                println!("Standalone native installation provenance is unverified. This invocation cannot authorize release of the original OAuth grant fence even if the follow-up is observed. Inspect the original lease before reauthorization; never replay it.");
            }
        }
        "jobs" if data["bindings"].is_array() => table(
            ["Job", "Provider", "Account", "Home", "Created"],
            items(&data["bindings"]).map(|row| {
                let provider = row["provider"]
                    .as_str()
                    .filter(|provider| !provider.is_empty())
                    .unwrap_or("codex");
                let home = if row["home_dir"].is_string() {
                    &row["home_dir"]
                } else {
                    &row["codex_home"]
                };
                [
                    cell(&row["job_id"]),
                    provider.into(),
                    cell(&row["alias"]),
                    cell(home),
                    cell(&row["created_at"]),
                ]
            }),
        ),
        "jobs" if data["action"] == "recovered" => {
            println!("Recovered AGY slot {}", cell(&data["alias"]))
        }
        "jobs" if data["conversation_id"].is_string() => {
            table(
                ["Conversation", "From", "To", "Action"],
                [[
                    cell(&data["conversation_id"]),
                    cell(&data["from"]),
                    cell(&data["to"]),
                    cell(&data["action"]),
                ]],
            );
            if data["resume_argv"].is_array() {
                println!(
                    "Resume in the original workspace (argv): {}",
                    data["resume_argv"]
                );
            }
        }
        "jobs" => job_resume(data),
        "backup" if data["files"].is_array() => {
            println!("Backup directory: {}", cell(&data["directory"]));
            table(
                ["File", "Bytes", "Modified"],
                items(&data["files"]).map(|row| {
                    [
                        cell(&row["name"]),
                        cell(&row["bytes"]),
                        cell(&row["modified_at"]),
                    ]
                }),
            );
        }
        "backup" => {
            table(
                ["File", "Provider", "Credentials", "Skipped", "Restored"],
                [[
                    cell(&data["name"]),
                    cell(&data["provider"]),
                    cell(&data["accounts"]),
                    cell(&data["skipped"]),
                    cell(&data["restored"]),
                ]],
            );
            if items(&data["details"]).next().is_some() {
                table(
                    [
                        "#", "Alias", "Route", "Project", "Region", "Decision", "Reason",
                    ],
                    items(&data["details"]).map(|row| {
                        [
                            cell(&row["index"]),
                            cell(&row["alias"]),
                            cell(&row["auth_method"]),
                            cell(&row["project_id"]),
                            cell(&row["location"]),
                            cell(&row["decision"]),
                            cell(&row["reason"]),
                        ]
                    }),
                );
            }
            if items(&data["codex_details"]).next().is_some() {
                table(
                    ["#", "Alias", "Scope", "Decision", "Reason"],
                    items(&data["codex_details"]).map(|row| {
                        [
                            cell(&row["index"]),
                            cell(&row["alias"]),
                            cell(&row["scope"]),
                            cell(&row["decision"]),
                            cell(&row["reason"]),
                        ]
                    }),
                );
            }
        }
        "settings" => table(
            ["AGY retry timer", "Timeout (seconds)"],
            [[yes(&data["enabled"]), cell(&data["timeout_secs"])]],
        ),
        "schedule" => schedule(data),
        "wakeup" => wakeup(data),
        "accounts" if data["accounts"].is_array() => table(
            [
                "Provider",
                "Account",
                "Scope",
                "Email",
                "Active",
                "Project ID",
                "Project name (local note)",
                "Region",
            ],
            items(&data["accounts"]).map(|row| {
                [
                    cell(&row["provider"]),
                    cell(&row["alias"]),
                    cell(&row["scope"]),
                    cell(&row["email"]),
                    yes(&row["active"]),
                    cell(&row["project_id"]),
                    cell(&row["project_name"]),
                    cell(&row["location"]),
                ]
            }),
        ),
        "accounts" if data["attempt"].is_string() => {
            if let Some(receipt) = data["receipt"].as_object() {
                let method = match receipt.get("auth_method").and_then(Value::as_str) {
                    Some("consumer") => "Subscription",
                    Some("gcp" | "business") => "Google Cloud project",
                    _ => "Unknown",
                };
                let saved = receipt
                    .get("saved_at")
                    .and_then(Value::as_i64)
                    .and_then(|s| DateTime::from_timestamp(s, 0))
                    .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
                    .unwrap_or_else(|| "Unknown".into());
                table(
                    [
                        "Saved AGY account",
                        "Billing",
                        "Project ID",
                        "Region",
                        "Saved at (UTC)",
                    ],
                    [[
                        cell(&receipt["alias"]),
                        method.into(),
                        cell(receipt.get("project_id").unwrap_or(&Value::Null)),
                        cell(receipt.get("location").unwrap_or(&Value::Null)),
                        saved,
                    ]],
                );
            } else {
                println!("No recent completed AGY login receipt was found for this attempt.");
            }
        }
        "accounts" if data["project_id"].is_string() && data["action"].is_null() => {
            table(
                ["Project ID", "Project name (local note)"],
                [[cell(&data["project_id"]), cell(&data["project_name"])]],
            );
        }
        "accounts" if data["saved"].is_boolean() => {
            if data["saved"] == true {
                println!("Saved new account {}", cell(&data["alias"]));
            } else {
                println!("No new account to save.");
            }
        }
        "accounts" => {
            table(
                ["Action", "Provider", "Account", "Scope"],
                [[
                    cell(&data["action"]),
                    cell(&data["provider"]),
                    cell(&data["alias"]),
                    cell(&data["scope"]),
                ]],
            );
            // Verification links are only useful when a human can click them.
            if data["action_url"]
                .as_str()
                .is_some_and(|url| !url.is_empty())
            {
                println!("Action URL: {}", cell(&data["action_url"]));
                if data["action_email"]
                    .as_str()
                    .is_some_and(|email| !email.is_empty())
                {
                    println!("Action email: {}", cell(&data["action_email"]));
                }
            }
        }
        "switch" => table(
            ["Account", "Scope", "Dry run", "Action"],
            items(&data["actions"]).map(|action| {
                [
                    cell(&data["target_alias"]),
                    cell(&data["scope"]),
                    yes(&data["dry_run"]),
                    cell(action),
                ]
            }),
        ),
        "recover" => table(
            ["Provider", "Status", "Message"],
            [[
                cell(&data["provider"]),
                cell(&data["status"]),
                cell(&data["message"]),
            ]],
        ),
        "service" => service(data),
        _ => (),
    }
}

fn service(data: &Value) {
    table(
        ["Service", "Action", "Running"],
        [[
            cell(&data["service"]["name"]),
            cell(&data["action"]),
            yes(&data["service"]["running"]),
        ]],
    );
    for line in items(&data["logs"]).filter_map(Value::as_str) {
        println!("{line}");
    }
    let details = &data["details"];
    if let Some(enabled) = details["linger_enabled"].as_bool() {
        println!("Linger: {}", if enabled { "enabled" } else { "disabled" });
    }
    if details["sources"]
        .as_array()
        .is_some_and(|rows| !rows.is_empty())
    {
        table(
            ["Owner", "Alias", "Local", "Remote"],
            items(&details["sources"]).map(|row| {
                [
                    cell(&row["owner"]),
                    cell(&row["alias"]),
                    cell(&row["local_projects"]),
                    cell(&row["remote_projects"]),
                ]
            }),
        );
    }
    let sync = &details["credential_sync"];
    if sync.is_object() {
        table(
            [
                "Mode",
                "Active evidence",
                "Credentials in sync",
                "Credential Manager",
                "Jetski",
                "CLI token",
            ],
            [[
                cell(&sync["mode"]),
                cell(&sync["active_state"]),
                if sync["in_sync"].is_boolean() {
                    yes(&sync["in_sync"])
                } else {
                    "unknown".into()
                },
                cell(&sync["credential_manager"]),
                cell(&sync["jetski"]["state"]),
                cell(&sync["cli_token"]["state"]),
            ]],
        );
        if sync["active_state"] == "conflict" {
            println!("Current active AGY login: UNKNOWN. In Windows file-only mode, use acct credentials agy-repair-targets for saved recovery choices. --force-stop-external does not resolve mismatched credentials.");
        }
        if sync["mode"].is_string() {
            println!("User file mode: {}", cell(&sync["user_file_mode"]));
            println!(
                "Current session matches user configuration: {}",
                if sync["matches_user_mode"].is_boolean() {
                    yes(&sync["matches_user_mode"])
                } else {
                    "unknown".into()
                }
            );
            println!("External CLI/Desktop storage mode: unknown (not inspected)");
            if sync["credential_manager_error"] == "AGY_CREDENTIAL_SESSION_UNAVAILABLE" {
                println!(
                    "Credential Manager cannot be checked from this Windows session (os error 1312)."
                );
            }
        }
    }
}

fn recovery_review_guidance(inspection: &acct_protocol::RecoveryInspection) -> Option<String> {
    if !inspection.can_review_shared_recovery() {
        return None;
    }
    let binding = inspection.review_binding.as_deref()?;
    let provider = match inspection.provider {
        acct_protocol::AccountProvider::Codex => "codex",
        acct_protocol::AccountProvider::Agy => "agy",
    };
    Some(format!(
        "Reviewed recovery generation: {binding}\nRun the same acct executable with the same global --data-dir and --codex-home options used for inspection, followed by:\n  recovery apply {provider} {binding}"
    ))
}

fn recovery(data: &Value) {
    if data["result"].is_object() {
        println!(
            "Recovery apply receipt for {}",
            cell(&data["result"]["provider"])
        );
        println!(
            "Reviewed recovery generation: {}",
            cell(&data["review_binding"])
        );
        println!("Result: {}", cell(&data["result"]["status"]));
        println!(
            "Inspect the provider again before another recovery action; do not reuse this binding."
        );
        return;
    }
    println!(
        "Recovery evidence for {} (read-only)",
        cell(&data["provider"])
    );
    table(
        ["Scope", "Source", "State", "Reason", "Next step", "Markers"],
        items(&data["sources"]).map(|row| {
            [
                cell(&row["scope"]),
                cell(&row["kind"]),
                cell(&row["state"]),
                cell(&row["reason"]),
                cell(&row["advice"]),
                cell(&row["marker_count"]),
            ]
        }),
    );
    println!("Unknown is not clear. Inspection does not recover, remove or retry any operation.");
    if let Some(guidance) =
        serde_json::from_value::<acct_protocol::RecoveryInspection>(data.clone())
            .ok()
            .as_ref()
            .and_then(recovery_review_guidance)
    {
        println!("{guidance}");
    } else {
        println!("No exact reviewed apply is available. Follow the evidence's next step and inspect the original context.");
    }
}

fn intent_commit_suffix(data: &Value, receipt: &Value) -> Option<String> {
    // A read-only inspection may race a previously dispatched commit. A
    // Prepared observation must never encourage replay of the original ID.
    if data.get("state").is_some() || receipt["committed"] != false {
        return None;
    }
    let id = receipt["confirmation"]
        .as_str()
        .filter(|id| acct_protocol::valid_switch_confirmation(id))?;
    let provider = match receipt["result"]["provider"].as_str()? {
        "agy" => "agy",
        "codex" => "codex",
        _ => return None,
    };
    Some(format!("switch-intent {provider} commit {id}"))
}

fn peer_binding(binding: &Value) {
    println!(
        "Host ID: {} | endpoint: {} | Host pin: {}",
        cell(&binding["host_id"]),
        cell(&binding["endpoint"]),
        cell(&binding["host_fingerprint"])
    );
    if binding["device_id"].is_string() {
        println!(
            "Agent ID: {} | client fingerprint: {}",
            cell(&binding["device_id"]),
            cell(&binding["client_fingerprint"])
        );
    }
}

fn switch_intent(data: &Value) {
    let (state, receipt) = if let Some(state) = data["state"].as_str() {
        (state, data.get("receipt").filter(|value| value.is_object()))
    } else if data["committed"] == true {
        ("committed", Some(data))
    } else if data["committed"] == false {
        ("prepared", Some(data))
    } else {
        ("unknown", None)
    };
    println!("Switch intent: {}", cell(&data["confirmation"]));
    if let Some(receipt) = receipt {
        match receipt["result"]["provider"].as_str() {
            Some("agy") => {
                let valid = serde_json::from_value::<acct_protocol::AgySwitchIntentReceipt>(
                    receipt.clone(),
                )
                .ok()
                .filter(acct_protocol::valid_agy_switch_intent_receipt);
                let Some(valid) = valid else {
                    println!("This AGY receipt cannot be verified. Do not submit it. Inspect the original device's AGY state.");
                    return;
                };
                for line in agy_review_lines(&valid.binding) {
                    println!("{line}");
                }
                if valid.committed {
                    // These are the local guarded provider transaction's
                    // actual fixed action results, including reload warnings.
                    for action in &valid.result.actions {
                        println!("{action}");
                    }
                }
            }
            Some("codex") => codex_review(receipt),
            _ => {
                println!("The provider is unknown. Do not submit this intent.");
                return;
            }
        }
    }
    match state {
        "prepared" => {
            if data.get("state").is_some() {
                println!("The intent was Prepared at the time of this read-only inspection. An earlier commit could still be in flight; do not resend it. Verify the actual account and recovery state.");
            } else {
                println!("Prepared only. No switch was applied. Review the exact selection and confirm once before it expires.");
            }
            if let Some(receipt) = receipt {
                println!("Expires (Unix seconds): {}", cell(&receipt["expires_at"]));
                if let Some(suffix) = intent_commit_suffix(data, receipt) {
                    println!("On the original device, keep the same acct executable, working directory, and same global --data-dir and --codex-home options used for preparation (also keep any --config and other global options). Append only:");
                    println!("  {suffix}");
                }
            }
        }
        "committed" => println!("The device confirmed this intent. Do not submit it again."),
        "expired" => println!("This preparation expired. Check the current selection before preparing another."),
        "consumed" => println!("The intent was consumed without a confirmed commit receipt. Inspect the account and recovery state; do not resubmit it."),
        _ => println!("No matching intent outcome is available. Do not infer success or failure, and do not retry from this absence."),
    }
}

fn codex_review(receipt: &Value) {
    let binding = &receipt["binding"];
    let request = &binding["request"];
    println!("Codex scope: {}", cell(&request["scope"]));
    for (label, row) in [
        ("Current", &binding["current"]),
        ("Target", &binding["target"]),
    ] {
        if row.is_null() {
            println!("{label}: no default account");
            continue;
        }
        println!("{label}: {}", cell(&row["alias"]));
        if row["email"].is_string() {
            println!("  Account: {}", cell(&row["email"]));
        }
        println!(
            "  Owner: {}  Home: {}",
            cell(&row["owner"]),
            cell(&row["home"])
        );
    }
    if binding["effective_backend"].is_string() {
        println!("State backend: {}", cell(&binding["effective_backend"]));
    }
    if binding["effective_source_owner"].is_string() {
        println!(
            "Workspace source owner: {}",
            cell(&binding["effective_source_owner"])
        );
    }
    if request["apply_saved"] == true {
        println!("Apply the saved authorization for the same desktop account.");
    }
}

fn agy_review_lines(b: &acct_protocol::AgySwitchIntentBinding) -> Vec<String> {
    use acct_protocol::{
        AgyCredentialSource as S, AgyIntentAuthMethod as M, AgyIntentLayout as L,
        AgyIntentLicense as P,
    };
    let layout = match b.layout {
        L::WindowsKeyring => "Windows Credential Manager and unified files",
        L::WindowsFileOnly => "Windows file-only (unified credential files)",
        L::LinuxLegacy => "Linux legacy CLI/Desktop files",
        L::LinuxUnified => "Linux unified CLI/Desktop files",
    };
    let mut lines = vec![
        format!("AGY shared login: {}", b.shared_home),
        format!("Selected storage: {layout}"),
    ];
    for (label, row) in [("Current", b.current.as_ref()), ("Target", Some(&b.target))] {
        let Some(row) = row else {
            lines.push(format!("{label}: no login found in the selected sources"));
            continue;
        };
        let saved = row.credential_id.as_deref().unwrap_or("not saved");
        lines.push(format!(
            "{label}: {} | email: {} | credential: {saved}",
            row.alias,
            row.email.as_deref().unwrap_or("unknown")
        ));
        let method = match row.route.method {
            M::Consumer => "consumer",
            M::Gcp => "GCP",
            M::Business => "business",
            M::Unknown => "unknown",
        };
        if row.route.method == M::Consumer {
            lines.push(format!("  Login: {method} (no GCP project)"));
        } else {
            let license = match row.route.license {
                P::Payg => "PAYG",
                P::Enterprise => "Enterprise",
                P::Unknown => "unverified",
            };
            lines.push(format!(
                "  Login: {method} | project ID: {} | region: {} | license: {license}",
                row.route.project_id.as_deref().unwrap_or("unverified"),
                row.route.location.as_deref().unwrap_or("unverified")
            ));
        }
    }
    if b.request.apply_saved {
        lines.push("Apply the updated saved authorization for the same credential.".into());
    }
    if b.layout == L::WindowsFileOnly && !b.sources.iter().any(|s| s.source == S::CredentialManager)
    {
        lines.push("Credential Manager: not inspected or modified. Check historical entries separately in the intended Windows user's interactive session.".into());
    }
    for source in &b.sources {
        if b.layout == L::WindowsFileOnly && source.source == S::CredentialManager {
            lines.push("  Credential Manager: historical observation from the prior storage behavior; not a current check or cleanup authorization.".into());
            continue;
        }
        let label = match source.source {
            S::CredentialManager => "Credential Manager",
            S::UnifiedCli => "unified CLI file",
            S::UnifiedDesktop => "unified Desktop file",
            S::LegacyCli => "legacy CLI file",
            S::LegacyDesktop => "legacy Desktop file",
            S::NativeSource => "native source",
        };
        lines.push(format!(
            "  {label}: {}",
            if source.present { "present" } else { "absent" }
        ));
    }
    let pids = |v: &[u32]| {
        if v.is_empty() {
            "none".to_owned()
        } else {
            v.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")
        }
    };
    lines.push(format!(
        "Reviewed external CLI PIDs to stop: {}",
        pids(&b.processes.external_pids)
    ));
    if matches!(b.layout, L::WindowsKeyring | L::WindowsFileOnly) {
        lines.push(format!(
            "Desktop parent PIDs (not stopped): {}; language server PIDs to reload: {}",
            pids(&b.processes.desktop_pids),
            pids(&b.processes.language_server_pids)
        ));
    } else {
        lines.push(format!(
            "Restart the reviewed AGY daemon: {}",
            if b.processes.restart_daemon {
                "yes"
            } else {
                "no"
            }
        ));
    }
    lines
}

fn status(data: &Value) {
    let providers = &data["providers"];
    let slots = items(&providers["codex"]["headless_slots"])
        .map(|slot| cell(&slot["alias"]))
        .collect::<Vec<_>>();
    let magpie = &providers["magpie"];
    table(
        ["Provider", "Active or configured", "Details"],
        [
            [
                "Codex".into(),
                cell(&providers["codex"]["active"]),
                if slots.is_empty() {
                    "No headless slots".into()
                } else {
                    format!("Headless: {}", slots.join(", "))
                },
            ],
            [
                "AGY".into(),
                if providers["agy"]["error"].is_object() {
                    "UNKNOWN".into()
                } else {
                    cell(&providers["agy"]["active"])
                },
                match providers["agy"]["linger_enabled"].as_bool() {
                    Some(true) => "Linger: enabled".into(),
                    Some(false) => "Linger: disabled".into(),
                    None => "-".into(),
                },
            ],
            [
                "Magpie".into(),
                yes(&magpie["configured"]),
                if magpie["error"].is_null() {
                    cell(&magpie["gateway"])
                } else {
                    failure(magpie)
                },
            ],
        ],
    );
    if providers["agy"]["error"].is_object() {
        println!("AGY login status is unconfirmed. Do not switch or overwrite an account until the selected native login is reviewed.");
        println!("For Windows file-only credential-store conflicts, use acct credentials agy-repair-targets to list saved recovery targets independently; --force-stop-external does not resolve the auth conflict.");
    }
    if data["services"]
        .as_array()
        .is_some_and(|rows| !rows.is_empty())
    {
        table(
            ["Service", "Running"],
            items(&data["services"]).map(|row| [cell(&row["name"]), yes(&row["running"])]),
        );
    }
    let processes = items(&data["processes"]).map(|row| {
        [
            cell(&row["name"]),
            yes(&row["running"]),
            items(&row["pids"]).map(cell).collect::<Vec<_>>().join(", "),
        ]
    });
    table(["Process", "Running", "PIDs"], processes);
    if data["recovery_required"] == true {
        table(
            ["Pending transaction", "Stage"],
            items(&data["pending_transactions"]).map(|row| [cell(&row["id"]), cell(&row["stage"])]),
        );
    }
}

fn quota(data: &Value, now: DateTime<Local>) {
    for (provider, field) in [("Codex", "codex_error"), ("AGY", "agy_error")] {
        if let Some(error) = data[field].as_object() {
            table(
                ["Provider", "Code", "Error"],
                [[
                    provider.into(),
                    cell(&error["code"]),
                    cell(&error["message"]),
                ]],
            );
        }
    }
    if data["codex"]
        .as_array()
        .is_some_and(|rows| !rows.is_empty())
    {
        table(
            [
                "Codex account",
                "Scope",
                "Source",
                "5h left",
                "7d left",
                "Reset cards",
                "Error",
            ],
            items(&data["codex"]).map(|row| {
                let [five_hour, seven_day] = codex_windows(&row["windows"], now);
                [
                    cell(&row["alias"]),
                    cell(&row["scope"]),
                    cell(&row["source"]),
                    five_hour,
                    seven_day,
                    reset_cards(&row["rate_limit_reset_credits"]),
                    failure(row),
                ]
            }),
        );
        for row in items(&data["codex"]) {
            for line in reset_card_lines(row) {
                println!("{line}");
            }
        }
    }
    if data["agy"].as_array().is_some_and(|rows| !rows.is_empty()) {
        table(
            [
                "AGY account",
                "Gemini 5h",
                "Gemini week",
                "3p 5h",
                "3p week",
                "Error / note",
            ],
            items(&data["agy"]).map(|row| {
                let [gemini_5h, gemini_weekly, third_party_5h, third_party_weekly] =
                    agy_buckets(&row["buckets"], now);
                [
                    cell(&row["alias"]),
                    gemini_5h,
                    gemini_weekly,
                    third_party_5h,
                    third_party_weekly,
                    agy_note(row),
                ]
            }),
        );
    }
    if let Some(gateways) = data["magpie_gateways"]
        .as_array()
        .filter(|rows| rows.len() > 1)
    {
        for gateway in gateways {
            magpie_quota(gateway, now, true);
        }
    } else if !data["magpie"].is_null() {
        magpie_quota(&data["magpie"], now, false);
    }
}

fn magpie_quota(magpie: &Value, now: DateTime<Local>, show_name: bool) {
    let gateway = cell(&magpie["gateway"]);
    let label = if show_name
        && magpie["gateway_name"]
            .as_str()
            .is_some_and(|name| !name.is_empty())
    {
        format!("{} ({gateway})", cell(&magpie["gateway_name"]))
    } else {
        gateway
    };
    table(
        ["Magpie gateway", "Models", "Error"],
        [[
            label,
            items(&magpie["models"]).count().to_string(),
            failure(magpie),
        ]],
    );
    let rows = magpie_rows(&magpie["quotas"], now);
    if !rows.is_empty() {
        table(
            ["Magpie provider", "Window", "Quota", "Reset", "Error"],
            rows,
        );
    }
    if items(&magpie["annotations"]).next().is_some() {
        table(
            ["Annotated model", "Multiplier", "Promo until", "Note"],
            items(&magpie["annotations"]).map(|row| {
                [
                    cell(&row["model"]),
                    cell(&row["multiplier"]),
                    cell(&row["promo_until"]),
                    cell(&row["note"]),
                ]
            }),
        );
    }
}

fn codex_windows(windows: &Value, now: DateTime<Local>) -> [String; 2] {
    ["5h", "7d"].map(|name| {
        let window = &windows[name];
        let reset = format_reset(
            window["reset_at"].as_str(),
            window["reset_in_secs"].as_u64(),
            now,
        );
        format_window(window, reset)
    })
}

fn agy_buckets(buckets: &Value, now: DateTime<Local>) -> [String; 4] {
    [
        "gemini_5h",
        "gemini_weekly",
        "third_party_5h",
        "third_party_weekly",
    ]
    .map(|name| {
        let bucket = &buckets[name];
        let reset = bucket["reset_at"]
            .as_str()
            .filter(|at| !at.is_empty())
            .and_then(|at| format_reset(Some(at), bucket["reset_in_secs"].as_u64(), now));
        format_window(bucket, reset)
    })
}

fn magpie_rows(quotas: &Value, now: DateTime<Local>) -> Vec<[String; 5]> {
    let mut rows = Vec::new();
    for provider in items(quotas) {
        let name = format!(
            "{}/{}",
            cell(&provider["provider"]),
            cell(&provider["name"])
        );
        if items(&provider["windows"]).next().is_none() {
            rows.push([name, "-".into(), "-".into(), "-".into(), failure(provider)]);
            continue;
        }
        rows.extend(items(&provider["windows"]).map(|window| {
            [
                name.clone(),
                cell(&window["name"]),
                cell(&window["display"]),
                format_reset(window["resets_at"].as_str(), None, now).unwrap_or_else(|| "-".into()),
                failure(provider),
            ]
        }));
    }
    rows
}

fn resume_dispatch_line(data: &Value) -> &'static str {
    match (data["dispatch_state"].as_str(), data["confirmed"].as_bool()) {
        (Some("not_started"), _) => "No native continuation was started. Inspect the original lease; do not replay the receipt.",
        (Some("follow_up_observed"), Some(true)) => "The requested new turn was observed; native success is not yet established.",
        (Some("native_started"), _) => "The native process started; the requested turn and its outcome are not confirmed.",
        (Some("supervisor_dispatched"), _) => "The supervisor was dispatched; native launch is not confirmed.",
        _ => "Native dispatch is unconfirmed. Inspect the original thread; do not resubmit.",
    }
}
fn resume_lease_lines(data: &Value) -> Vec<String> {
    let mut lines = vec![format!(
        "Codex desktop resume lease: {} (phase: {})",
        cell(&data["state"]),
        cell(&data["phase"])
    )];
    lines.push(match data["state"].as_str() {
        Some("no_record") => "No lease record was found in this selected context.",
        Some("clear") => "No pending lease was observed in this selected context.",
        Some("active") => "A tracked process is still active; release is not authorized.",
        Some("busy_or_unknown") => "The lease is busy or could not be confirmed; release is not authorized.",
        Some("pending_review") => "A pending lease may be reviewed for release; this does not confirm the previous turn succeeded.",
        Some("previous_boot_review") => "A previous boot was positively confirmed. Review the exact lease before release; any uncertain old OAuth grant remains fenced.",
        _ => "The lease state could not be confirmed; do not proceed on unknown evidence.",
    }.into());
    if let Ok(target) =
        serde_json::from_value::<acct_protocol::DesktopResumeLeaseTarget>(data["target"].clone())
    {
        if target.valid() {
            lines.push(format!(
                "Original thread: {} | interrupted turn: {} | created (Unix): {}",
                target.thread_id, target.turn_id, target.created_at_unix
            ));
            if target.grant_release_eligible == Some(false) {
                lines.push("Standalone native installation provenance is unverified; its result cannot authorize release of the original OAuth grant fence.".into());
            }
            if target.tree_ended {
                lines.push("The owned process tree ended.".into());
            }
            if let Some(released) = target.original_grant_released {
                lines.push(
                    if released {
                        "Original grant fence: released."
                    } else {
                        "This operation did not release the original grant fence; do not retry the old authorization."
                    }
                    .into(),
                );
            }
            if let Some(turn) = &target.observed_turn_id {
                lines.push(format!("Observed follow-up turn: {turn}"));
            }
            lines.push(
                if target.native_succeeded {
                    "Correlated native success confirmed."
                } else {
                    "Native success has not been confirmed."
                }
                .into(),
            );
            lines.push(format!("Historical supervisor/child PIDs: {:?}/{:?} (identifiers only; never terminate by number).", target.recorded_supervisor_pid, target.recorded_child_pid));
        }
    }
    if data["failure"].is_string() {
        lines.push(format!(
            "Recorded worker outcome: {}",
            cell(&data["failure"])
        ));
    }
    if matches!(
        data["state"].as_str(),
        Some("pending_review" | "previous_boot_review")
    ) && data["can_release"] == true
    {
        if let Some(binding) = data["review_binding"]
            .as_str()
            .filter(|b| acct_protocol::valid_desktop_resume_lease_binding(b))
        {
            lines.push("Use the same --data-dir and --codex-home values as the original desktop resume operation.".into());
            let attest = if data["requires_confirmed_stopped"] == true {
                lines.push("Confirm every related process has stopped before release. A detected live writer still blocks release.".into());
                " --confirmed-stopped"
            } else {
                ""
            };
            lines.push(format!(
                "Reviewed release: acct jobs resume-lease-release {binding}{attest}"
            ));
        }
    }
    lines.push("Release does not run, kill, or retry the previous turn. Never submit an uncertain turn again.".into());
    lines
}

fn job_resume(data: &Value) {
    table(
        ["Job", "Provider", "Account", "Ready", "Wait", "Resume"],
        [[
            cell(&data["job_id"]),
            cell(&data["provider"]),
            cell(&data["alias"]),
            yes(&data["slot_available"]),
            reset_cell(&data["earliest_reset_at"], &data["wait_secs"]),
            cell(&data["resume_command"]),
        ]],
    );
    if data["alternative_alias"]
        .as_str()
        .is_some_and(|alias| !alias.is_empty())
    {
        println!("Alternative account: {}", cell(&data["alternative_alias"]));
    }
    if let Some(hint) = data["restart_hint"]
        .as_str()
        .filter(|hint| !hint.is_empty())
    {
        println!("Restart hint: {hint}");
    }
}

fn schedule(data: &Value) {
    if let Some(id) = data["scheduler_id"].as_str() {
        println!("Scheduler ID: {id}");
    }
    if let Some(fleet) = data["fleet"].as_object() {
        println!(
            "Warmup fleet: {} (primary: {})",
            if fleet["instance"] == fleet["authority"] {
                "primary"
            } else {
                "follower"
            },
            cell(&fleet["authority"])
        );
    }
    let cadence = if data["after_reset"].as_bool() == Some(true) {
        "after verified 5h reset".into()
    } else {
        match data["interval_mins"].as_u64() {
            Some(mins) => format!("every {mins} min"),
            None => data["cron"]
                .as_str()
                .filter(|cron| !cron.is_empty())
                .map_or_else(|| "-".into(), str::to_owned),
        }
    };
    let accounts = if data["all"].as_bool() == Some(true) {
        "all headless accounts".into()
    } else if items(&data["accounts"]).next().is_some() {
        items(&data["accounts"])
            .map(cell)
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        "-".into()
    };
    table(
        [
            "Enabled",
            "Backend",
            "Schedule",
            "Max delay (min)",
            "Accounts",
            "Command",
        ],
        [[
            yes(&data["enabled"]),
            cell(&data["backend"]),
            cadence,
            data["jitter_mins"].as_u64().unwrap_or_default().to_string(),
            accounts,
            cell(&data["command"]),
        ]],
    );
    if let Some(warning) = data["warning"]
        .as_str()
        .filter(|warning| !warning.is_empty())
    {
        println!("Warning: {warning}");
    }
}

fn wakeup(data: &Value) {
    table(
        ["Job", "Provider", "Account", "Ready", "Wait", "Alternative"],
        items(&data["jobs"]).map(|row| {
            [
                cell(&row["job_id"]),
                cell(&row["provider"]),
                cell(&row["alias"]),
                yes(&row["slot_available"]),
                reset_cell(&row["earliest_reset_at"], &row["wait_secs"]),
                cell(&row["alternative_alias"]),
            ]
        }),
    );
    table(
        [
            "Account",
            "Provider",
            "Scope",
            "Available",
            "Left",
            "Reset",
            "Error",
        ],
        items(&data["accounts"]).map(|row| {
            [
                cell(&row["alias"]),
                cell(&row["provider"]),
                cell(&row["scope"]),
                yes(&row["available"]),
                percent(&row["remaining_pct"]),
                reset_cell(&row["reset_at"], &row["reset_in_secs"]),
                cell(&row["error"]),
            ]
        }),
    );
}

fn reset_cards(summary: &Value) -> String {
    summary["available_count"]
        .as_u64()
        .map_or_else(|| "unknown (no count)".into(), |n| format!("{n} available"))
}
fn display_text(v: &Value) -> Option<String> {
    let safe = v
        .as_str()?
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>();
    let text = safe.trim();
    (!text.is_empty()).then(|| text.to_owned())
}
fn reset_timestamp(v: &Value) -> Option<String> {
    let at = DateTime::parse_from_rfc3339(v.as_str()?).ok()?;
    Some(
        at.with_timezone(&chrono::Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    )
}
fn reset_card_lines(row: &Value) -> Vec<String> {
    let summary = &row["rate_limit_reset_credits"];
    let Some(count) = summary["available_count"].as_u64() else {
        return vec![];
    };
    let mut heading = format!(
        "Reset cards for {} ({}): {count} available",
        cell(&row["alias"]),
        cell(&row["scope"])
    );
    if let Some(total) = summary["total_earned_count"].as_u64() {
        heading.push_str(&format!("; {total} earned in total"));
    }
    let source = if summary["details_snapshot_at"].is_string() {
        "ChatGPT reset-card details"
    } else {
        match row["source"].as_str() {
            Some("live_rpc") => "Codex native quota",
            Some("live_http") => "ChatGPT usage",
            Some("rollout_cache") => "local cached quota (not live)",
            _ => "source unknown",
        }
    };
    let at = reset_timestamp(&summary["details_snapshot_at"])
        .or_else(|| reset_timestamp(&row["snapshot_at"]))
        .unwrap_or_else(|| "time not provided".into());
    let mut lines = vec![heading, format!("  Source: {source}; sampled: {at}")];
    match summary["credits"].as_array(){
        None if count>0=>lines.push("  Only the available count was supplied; no per-card type or expiry data was supplied.".into()),
        Some(cards) if cards.is_empty() && count>0=>lines.push("  The detail list is empty; the available count is still reported separately.".into()),
        Some(cards) if !cards.is_empty()=>{
            let known=cards.iter().filter(|v|v["status"]=="available").count() as u64;
            let unknown=cards.iter().filter(|v|!matches!(v["status"].as_str(),Some("available"|"redeeming"|"redeemed"))).count() as u64;
            for (i,card) in cards.iter().enumerate(){
                let kind=match card["reset_type"].as_str(){Some("codex_rate_limits")=>"Codex rate-limit reset",None=>"type not provided",_=>"unrecognized type"};
                let status=match card["status"].as_str(){Some("available")=>"available",Some("redeeming")=>"redeeming",Some("redeemed")=>"redeemed",None=>"status not provided",_=>"status unknown"};
                let expiry=if let Some(at)=reset_timestamp(&card["expires_at"]){format!("expires {at}")}else if card["expires_at"].is_string()||card["expiry_status"]=="invalid"{"invalid expiry time".into()}else if card["expiry_status"]=="never"{"never expires".into()}else{"expiry not provided".into()};
                lines.push(format!("  #{}: {kind}; {status}; {expiry}",i+1));
                if let Some(name)=display_text(&card["name"]){lines.push(format!("    Title: {name}"));}
                if let Some(desc)=display_text(&card["description"]){lines.push(format!("    Description: {desc}"));}
                if let Some(at)=reset_timestamp(&card["granted_at"]){lines.push(format!("    Granted: {at}"));}
            }
            let missing=count.saturating_sub(known+unknown);
            if missing>0{lines.push(format!("  The provider did not supply per-card rows for {missing} additional available resets."));}
            if unknown>0{lines.push(format!("  {unknown} detail row(s) have unconfirmed status; the reported balance is {count} available."));}
            if known>count{lines.push("  Detail statuses and the reported available count disagree; the reported count is authoritative.".into());}
        }
        _=>{},
    }
    if summary["details_error"].is_object() {
        use acct_protocol::error_codes as c;
        let error = &summary["details_error"];
        let reason = match error["code"].as_str() {
            Some(c::CREDENTIAL_INVALID) => "credential invalid or identity mismatch",
            Some(c::QUOTA_FORBIDDEN) => "access denied",
            Some(c::QUOTA_RATE_LIMITED) => "rate limited",
            Some(c::QUOTA_TIMEOUT) => "timed out",
            Some(c::QUOTA_NETWORK) => "network error",
            _ => "no valid detail response",
        };
        let http = error["details"]["http_status"]
            .as_u64()
            .filter(|s| (100..=599).contains(s))
            .map_or_else(String::new, |s| format!(" (HTTP {s})"));
        lines.push(format!("  Reset-card detail read failed: {reason}{http}; the original usage snapshot is retained."));
    }
    lines
}
fn reset_cell(reset_at: &Value, reset_in_secs: &Value) -> String {
    let reset = reset_at.as_str().filter(|at| !at.is_empty());
    match reset_in_secs.as_u64() {
        Some(0) => "ready now".into(),
        Some(secs) => match reset {
            Some(at) => format!("{} ({at})", format_countdown(secs)),
            None => format_countdown(secs),
        },
        None => reset.map_or_else(|| "-".into(), str::to_owned),
    }
}

fn percent(value: &Value) -> String {
    let Some(remaining) = value.as_f64() else {
        return "-".into();
    };
    let remaining = format!("{remaining:.2}");
    format!("{}%", remaining.trim_end_matches('0').trim_end_matches('.'))
}

/// AGY business credentials bill through GCP and have no consumer windows; show the
/// note where a quota error would otherwise sit.
fn agy_note(row: &Value) -> String {
    let error = failure(row);
    if error != "-" {
        return error;
    }
    let Some(note) = row["billing_note"].as_str().filter(|note| !note.is_empty()) else {
        return "-".into();
    };
    match row["project_id"].as_str().filter(|id| !id.is_empty()) {
        Some(project) => format!("{note} ({project})"),
        None => note.to_string(),
    }
}

fn items(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

fn cell(value: &Value) -> String {
    match value {
        Value::Null => "-".into(),
        Value::String(s) if s.is_empty() => "-".into(),
        Value::String(s) => s
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect(),
        _ => value.to_string(),
    }
}

fn yes(value: &Value) -> String {
    if value == true {
        "yes".into()
    } else {
        "no".into()
    }
}

fn failure(row: &Value) -> String {
    cell(&row["error"]["message"])
}

fn format_window(window: &Value, reset: Option<String>) -> String {
    let Some(remaining) = window["remaining_pct"].as_f64() else {
        return "-".into();
    };
    let remaining = format!("{remaining:.2}");
    let remaining = remaining.trim_end_matches('0').trim_end_matches('.');
    match reset {
        Some(reset) => format!("{remaining}% ({reset})"),
        None => format!("{remaining}%"),
    }
}

fn format_reset(
    reset_at: Option<&str>,
    reset_in_secs: Option<u64>,
    now: DateTime<Local>,
) -> Option<String> {
    let Some(reset_at) = reset_at.and_then(|at| DateTime::parse_from_rfc3339(at).ok()) else {
        return reset_in_secs.map(format_countdown);
    };
    let until_reset = reset_at.signed_duration_since(now);
    let countdown =
        format_countdown(reset_in_secs.unwrap_or(until_reset.num_seconds().max(0) as u64));
    let time_format = if until_reset > TimeDelta::days(1) {
        "%m-%d %H:%M"
    } else {
        "%H:%M"
    };
    let reset_at = reset_at.with_timezone(&Local);
    Some(format!("{countdown} / {}", reset_at.format(time_format)))
}

fn format_countdown(seconds: u64) -> String {
    let minutes = seconds / 60;
    let hours = minutes / 60;
    let (major, major_unit, minor, minor_unit) = match seconds {
        86400.. => (hours / 24, 'd', hours % 24, 'h'),
        3600.. => (hours, 'h', minutes % 60, 'm'),
        60.. => (minutes, 'm', 0, 's'),
        0 => return "0m".into(),
        _ => (seconds, 's', 0, 's'),
    };
    if minor == 0 {
        format!("{major}{major_unit}")
    } else {
        format!("{major}{major_unit}{minor}{minor_unit}")
    }
}

fn table<const N: usize>(headers: [&str; N], rows: impl IntoIterator<Item = [String; N]>) {
    let rows: Vec<_> = rows.into_iter().collect();
    let mut widths = headers.map(|header| header.chars().count());
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let print_row = |row: &[String; N]| {
        for (i, value) in row.iter().enumerate() {
            if i + 1 < N {
                print!("{value:<width$}  ", width = widths[i]);
            } else {
                println!("{value}");
            }
        }
    };
    print_row(&headers.map(str::to_owned));
    if rows.is_empty() {
        println!("(none)");
    }
    for row in &rows {
        print_row(row);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn now() -> DateTime<Local> {
        DateTime::parse_from_rfc3339("2026-12-10T15:39:00Z")
            .unwrap()
            .with_timezone(&Local)
    }

    #[test]
    fn dispatch_text_never_claims_a_launch_from_missing_or_pre_native_evidence() {
        use serde_json::json;
        assert!(resume_dispatch_line(&json!({"confirmed":false})).contains("unconfirmed"));
        assert!(
            resume_dispatch_line(&json!({"confirmed":false,"dispatch_state":"not_started"}))
                .starts_with("No native")
        );
        assert!(resume_dispatch_line(
            &json!({"confirmed":false,"dispatch_state":"supervisor_dispatched"})
        )
        .contains("not confirmed"));
        assert!(!resume_dispatch_line(&json!({"confirmed":true})).contains("was observed"));
        let lines=resume_lease_lines(&json!({"phase":"running","state":"busy_or_unknown","target":{"thread_id":"01234567-89ab-cdef-abcd-1234567890ab","turn_id":"old","created_at_unix":100,"observed_turn_id":"new","native_succeeded":false}})).join("\n");
        assert!(
            lines.contains("Observed follow-up turn: new")
                && lines.contains("Native success has not been confirmed")
        );
        assert!(!lines.contains("Reviewed release:"));
    }
    #[test]
    fn resume_lease_display_never_offers_release_for_unknown_or_live_state() {
        let binding = "b".repeat(64);
        let pending = json!({"state":"pending_review","phase":"running","can_release":true,"review_binding":binding,"requires_confirmed_stopped":true});
        let visible = resume_lease_lines(&pending).join("\n");
        assert!(
            visible.contains("--confirmed-stopped")
                && visible.contains("--data-dir")
                && visible.contains("--codex-home")
        );
        assert!(visible.contains("Never submit an uncertain turn again"));
        let prev = json!({"state":"previous_boot_review","phase":"launch_pending","can_release":true,"review_binding":binding,"requires_confirmed_stopped":false});
        let text = resume_lease_lines(&prev).join("\n");
        assert!(
            text.contains("previous boot was positively confirmed")
                && text.contains("old OAuth grant remains fenced")
        );
        assert!(!text.contains("--confirmed-stopped"));
        for state in ["active", "busy_or_unknown", "unknown", "clear", "no_record"] {
            let data = json!({"state":state,"phase":null,"can_release":false,"review_binding":null,"requires_confirmed_stopped":false});
            let text = resume_lease_lines(&data).join("\n");
            assert!(!text.contains("acct jobs resume-lease-release"));
        }
    }

    #[test]
    fn agy_review_names_the_exact_slot_and_does_not_guess_billing_or_restart_the_app() {
        let uuid = "793e67ef-70cf-49f1-938c-ee3d5faa16d8";
        let binding: acct_protocol::AgySwitchIntentBinding = serde_json::from_value(json!({
            "request":{"target_alias":"fixture-gcp","credential_id":uuid,"force_stop_external":true,"reload_desktop_servers":true,"apply_saved":false},
            "current":{"alias":"fixture-consumer","credential_id":null,"owner":"f".repeat(64),"email":"fixture@example.test","saved":false,"reauth_pending":false,
                "route":{"method":"consumer","project_id":null,"location":null,"license":"unknown"}},
            "target":{"alias":"fixture-gcp","credential_id":uuid,"owner":"f".repeat(64),"email":"fixture@example.test","saved":true,"reauth_pending":false,
                "route":{"method":"gcp","project_id":"fixture-project","location":null,"license":"unknown"}},
            "shared_home":"fixture-home", "context_id":"e".repeat(64),"layout":"windows_keyring",
            "sources":[{"source":"credential_manager","present":true},{"source":"unified_cli","present":false},{"source":"unified_desktop","present":true}],
            "processes":{"external_pids":[31],"desktop_pids":[32],"language_server_pids":[33],"restart_daemon":false}
        })).unwrap();
        assert!(acct_protocol::valid_agy_switch_intent_binding(&binding));
        let visible = agy_review_lines(&binding).join("\n");
        for expected in [
            "fixture-consumer",
            "not saved",
            "fixture-gcp",
            uuid,
            "project ID: fixture-project | region: unverified | license: unverified",
            "Credential Manager: present",
            "unified CLI file: absent",
            "external CLI PIDs to stop: 31",
            "Desktop parent PIDs (not stopped): 32",
            "language server PIDs to reload: 33",
        ] {
            assert!(visible.contains(expected), "{expected}");
        }
        assert!(!visible.contains("PAYG"));
        let mut historical = binding.clone();
        historical.layout = acct_protocol::AgyIntentLayout::WindowsFileOnly;
        let old_receipt = agy_review_lines(&historical).join("\n");
        assert!(old_receipt.contains("historical observation"));
        assert!(!old_receipt.contains("Credential Manager: present"));
        historical.sources.retain(|source| {
            source.source != acct_protocol::AgyCredentialSource::CredentialManager
        });
        let current_receipt = agy_review_lines(&historical).join("\n");
        assert!(current_receipt.contains("not inspected or modified"));
        assert!(!current_receipt.contains("historical observation"));
    }

    #[test]
    fn recovery_guidance_requires_owned_reviewable_generation_and_preserves_original_route() {
        use acct_protocol::{
            AccountProvider, RecoveryAdvice, RecoveryInspection, RecoveryReason, RecoveryScope,
            RecoverySource, RecoverySourceKind, RecoveryState,
        };
        let binding = "b".repeat(64);
        let mut inspection = RecoveryInspection {
            provider: AccountProvider::Codex,
            sources: vec![
                RecoverySource {
                    scope: RecoveryScope::Shared,
                    kind: RecoverySourceKind::TransactionJournal,
                    state: RecoveryState::Clear,
                    reason: RecoveryReason::Absent,
                    advice: RecoveryAdvice::None,
                    marker_count: Some(0),
                },
                RecoverySource {
                    scope: RecoveryScope::Shared,
                    kind: RecoverySourceKind::NativeFence,
                    state: RecoveryState::Pending,
                    reason: RecoveryReason::OwnedFence,
                    advice: RecoveryAdvice::ReviewTransaction,
                    marker_count: Some(1),
                },
            ],
            review_binding: None,
        };
        assert!(recovery_review_guidance(&inspection).is_none());
        inspection.review_binding = Some(binding.clone());
        let guidance = recovery_review_guidance(&inspection).unwrap();
        assert!(guidance.contains("same acct executable"));
        assert!(guidance.contains("same global --data-dir and --codex-home options"));
        assert!(guidance.contains(&format!("recovery apply codex {binding}")));
        assert!(!guidance.contains("acct recovery apply"));
        inspection.sources[1].reason = RecoveryReason::ForeignFence;
        inspection.sources[1].advice = RecoveryAdvice::UseOriginalContext;
        inspection.sources[1].marker_count = None;
        assert!(recovery_review_guidance(&inspection).is_none());
        inspection.review_binding = Some("malformed".into());
        assert!(recovery_review_guidance(&inspection).is_none());
    }

    #[test]
    fn codex_quota_and_warmup_window_cells() {
        let now = now();
        let windows = json!({
            "5h": {
                "remaining_pct": 95.0,
                "reset_at": "2026-12-10T17:17:00+01:00",
                "reset_in_secs": 2220
            },
            "7d": {"remaining_pct": 83.70, "reset_at": "2026-12-15T02:39:00Z"}
        });
        let short_reset = now + TimeDelta::minutes(38);
        let long_reset = now + TimeDelta::hours(107);
        assert_eq!(
            codex_windows(&windows, now),
            [
                format!("95% (37m / {})", short_reset.format("%H:%M")),
                format!("83.7% (4d11h / {})", long_reset.format("%m-%d %H:%M")),
            ]
        );

        let windows = json!({
            "5h": {"remaining_pct": 100.0},
            "7d": {"remaining_pct": null, "reset_at": "2026-12-15T02:39:00Z"}
        });
        assert_eq!(codex_windows(&windows, now), ["100%", "-"]);
        let windows = json!({"5h": {"remaining_pct": 50.0, "reset_in_secs": 45}});
        assert_eq!(codex_windows(&windows, now), ["50% (45s)", "-"]);
    }

    #[test]
    fn agy_formats_all_buckets_with_optional_resets() {
        let now = now();
        let buckets = json!({
            "gemini_5h": {"remaining_pct": 96.5, "reset_at": "2026-12-10T17:54:00Z"},
            "gemini_weekly": {"remaining_pct": 100.0, "reset_at": null, "reset_in_secs": 45},
            "third_party_5h": {"remaining_pct": 100.0, "reset_at": ""},
            "third_party_weekly": {"remaining_pct": 66.79, "reset_at": "2026-12-11T15:39:00Z"}
        });
        let short_reset = now + TimeDelta::minutes(135);
        let daily_reset = now + TimeDelta::days(1);
        assert_eq!(
            agy_buckets(&buckets, now),
            [
                format!("96.5% (2h15m / {})", short_reset.format("%H:%M")),
                "100%".into(),
                "100%".into(),
                format!("66.79% (1d / {})", daily_reset.format("%H:%M")),
            ]
        );
    }

    #[test]
    fn magpie_rows_show_resets_or_a_dash() {
        let now = now();
        let quotas = json!([{
            "provider": "codex",
            "name": "work",
            "windows": [
                {"name": "5h", "display": "42 / 100", "resets_at": "2026-12-10T15:39:45Z"},
                {"name": "7d", "display": "80 / 100", "resets_at": null},
                {"name": "monthly", "display": "100 / 100", "resets_at": ""},
                {"name": "yearly", "display": "100 / 100"}
            ]
        }]);
        let reset = now + TimeDelta::seconds(45);
        assert_eq!(
            magpie_rows(&quotas, now),
            [
                [
                    "codex/work".into(),
                    "5h".into(),
                    "42 / 100".into(),
                    format!("45s / {}", reset.format("%H:%M")),
                    "-".into(),
                ],
                ["codex/work", "7d", "80 / 100", "-", "-"].map(str::to_owned),
                ["codex/work", "monthly", "100 / 100", "-", "-"].map(str::to_owned),
                ["codex/work", "yearly", "100 / 100", "-", "-"].map(str::to_owned),
            ]
        );
    }

    #[test]
    fn elapsed_resets_use_zero_countdown() {
        let now = now();
        let reset = now - TimeDelta::minutes(1);
        assert_eq!(
            format_reset(Some("2026-12-10T15:38:00Z"), None, now),
            Some(format!("0m / {}", reset.format("%H:%M")))
        );
    }

    #[test]
    fn reset_cells_cover_ready_countdowns_and_absolute_times() {
        assert_eq!(reset_cell(&json!(""), &json!(0)), "ready now");
        assert_eq!(reset_cell(&json!(null), &json!(5400)), "1h30m");
        assert_eq!(
            reset_cell(&json!("2026-12-11T00:00:00Z"), &json!(null)),
            "2026-12-11T00:00:00Z"
        );
        assert_eq!(reset_cell(&json!(null), &json!(null)), "-");
        assert_eq!(
            reset_cell(&json!("2026-12-11T00:00:00Z"), &json!(90)),
            "1m (2026-12-11T00:00:00Z)"
        );
    }

    #[test]
    fn percent_formats_remaining_values() {
        assert_eq!(percent(&json!(82.0)), "82%");
        assert_eq!(percent(&json!(66.79)), "66.79%");
        assert_eq!(percent(&json!(null)), "-");
    }

    #[test]
    fn agy_notes_surface_billing_notes_only_without_an_error() {
        assert_eq!(
            agy_note(&json!({
                "error": null,
                "billing_note": "GCP project billing (fallback)",
                "project_id": "gcp-project-1",
            })),
            "GCP project billing (fallback) (gcp-project-1)"
        );
        assert_eq!(
            agy_note(&json!({ "error": null, "billing_note": "GCP project billing (fallback)" })),
            "GCP project billing (fallback)"
        );
        assert_eq!(
            agy_note(&json!({
                "error": { "message": "boom" },
                "billing_note": "GCP project billing (fallback)",
            })),
            "boom"
        );
        assert_eq!(
            agy_note(&json!({ "error": null, "billing_note": null })),
            "-"
        );
    }
    #[test]
    fn reset_card_human_and_json_balance_details_are_consistent_and_safe() {
        use acct_protocol::ResetCredits;
        let summary:ResetCredits=serde_json::from_value(json!({
            "available_count":3,"total_earned_count":6,"details_snapshot_at":"2026-12-28T01:05:00Z",
            "details_error":{"code":"QUOTA_FORBIDDEN","message":"do-not-print-raw-error","details":{"http_status":403,"private":"secret-fixture"}},
            "credits":[
                {"name":"Official full reset","reset_type":"codex_rate_limits","status":"available","expires_at":null,"expiry_status":"never","granted_at":"2026-12-01T00:00:00Z","description":"Provider description","id":"redemption-fixture"},
                {"name":"","reset_type":"unknown","status":"unknown","expires_at":null},
                {"name":"","status":"redeemed","expires_at":null,"expiry_status":"invalid"}
            ]
        })).unwrap();
        let wire = serde_json::to_value(summary).unwrap();
        assert_eq!(wire["available_count"], 3);
        assert_eq!(wire["credits"][0]["expiry_status"], "never");
        let row = json!({"alias":"fixture","scope":"headless","source":"live_http","snapshot_at":"2026-12-28T01:00:00Z","rate_limit_reset_credits":wire});
        assert_eq!(reset_cards(&row["rate_limit_reset_credits"]), "3 available");
        let visible = reset_card_lines(&row).join("\n");
        for text in [
            "3 available",
            "6 earned in total",
            "ChatGPT reset-card details",
            "2026-12-28T01:05:00Z",
            "Official full reset",
            "Provider description",
            "Granted: 2026-12-01T00:00:00Z",
            "never expires",
            "status unknown",
            "expiry not provided",
            "redeemed",
            "invalid expiry time",
            "1 additional available resets",
            "access denied (HTTP 403)",
        ] {
            assert!(visible.contains(text), "missing {text} in {visible}");
        }
        assert!(
            !visible.contains("redemption-fixture")
                && !visible.contains("secret-fixture")
                && !visible.contains("do-not-print-raw-error")
        );
        let zero = json!({"available_count":0,"credits":null});
        assert_eq!(reset_cards(&zero), "0 available");
        assert_eq!(reset_cards(&Value::Null), "unknown (no count)");
        let row = json!({"alias":"fixture","scope":"desktop","source":"live_rpc","snapshot_at":"2026-12-28T02:00:00Z","rate_limit_reset_credits":{"available_count":2,"credits":null}});
        let lines = reset_card_lines(&row).join(" ");
        assert!(
            lines.contains("2 available")
                && lines.contains("Only the available count")
                && lines.contains("Codex native quota")
                && lines.contains("2026-12-28T02:00:00Z")
        );
    }
}

#[cfg(test)]
mod reviewed_intent_display_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_initial_prepare_response_has_commit_suffix() {
        for provider in ["agy", "codex"] {
            let receipt = json!({"confirmation":"a".repeat(48), "committed":false, "result":{"provider":provider}});
            assert!(intent_commit_suffix(&receipt, &receipt).is_some());
            let observed = json!({"state":"prepared","receipt":receipt});
            assert!(intent_commit_suffix(&observed, &observed["receipt"]).is_none());
        }
        let committed =
            json!({"confirmation":"a".repeat(48), "committed":true, "result":{"provider":"agy"}});
        assert!(intent_commit_suffix(&committed, &committed).is_none());
    }
}
