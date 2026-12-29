//! Bounded maintenance of locally installed harnesses. No provider credentials,
//! arbitrary commands, or remote paths are accepted by this interface.
mod activity;
mod install;

use crate::{paths::Paths, CoreError};
use acct_protocol::maintenance_cli::{
    CliActivitySnapshot, CliActivityState, CliInstallSource, CliMaintenanceInspection, CliTool,
    CliUpdateMethod, CliUpgradeResult,
};

pub use activity::MaintenanceRunGuard;
pub(crate) use install::resolve_npm_codex_command;

/// Hold from before a provider-affecting operation starts until its children and
/// bookkeeping have finished. All profiles belonging to this OS user share it.
pub fn managed_run_guard(paths: &Paths, tool: CliTool) -> Result<MaintenanceRunGuard, CoreError> {
    activity::gate(paths, tool, false)
}

/// No native CLI, command-line strings or credential files are read/launched.
pub fn activity_snapshot(paths: &Paths) -> CliActivitySnapshot {
    activity::snapshot(paths, None)
}

/// An explicit invalid Codex home must not cause reads from a fallback
/// home. Keep independent AGY and Pi inventory instead of hiding all tools.
pub fn activity_snapshot_independent(
    paths: &Paths,
    codex_path_unavailable: bool,
) -> CliActivitySnapshot {
    if !codex_path_unavailable {
        return activity_snapshot(paths);
    }
    independent_activity(|tool| activity::one(paths, tool, false))
}

fn independent_activity(
    mut observe: impl FnMut(CliTool) -> acct_protocol::maintenance_cli::CliActivity,
) -> CliActivitySnapshot {
    CliActivitySnapshot {
        tools: CliTool::ALL
            .into_iter()
            .map(|tool| {
                if tool == CliTool::Codex {
                    acct_protocol::maintenance_cli::CliActivity {
                        tool,
                        state: CliActivityState::Unknown,
                        process_count: None,
                        managed_busy: None,
                    }
                } else {
                    observe(tool)
                }
            })
            .collect(),
    }
}

#[cfg(test)]
#[test]
fn unavailable_codex_activity_never_reads_fallback_but_observes_other_tools() {
    use acct_protocol::maintenance_cli::CliActivity;
    let mut requested = Vec::new();
    let result = independent_activity(|tool| {
        requested.push(tool);
        CliActivity {
            tool,
            state: CliActivityState::ProcessPresent,
            process_count: Some(1),
            managed_busy: Some(false),
        }
    });
    assert!(!requested.contains(&CliTool::Codex));
    assert_eq!(requested.len(), 2);
    assert!(requested.contains(&CliTool::Agy) && requested.contains(&CliTool::Pi));
    let codex = result
        .tools
        .iter()
        .find(|row| row.tool == CliTool::Codex)
        .unwrap();
    assert_eq!(codex.state, CliActivityState::Unknown);
    assert_eq!(codex.process_count, None);
    assert_eq!(codex.managed_busy, None);
    assert!(result
        .tools
        .iter()
        .filter(|row| row.tool != CliTool::Codex)
        .all(|row| row.state == CliActivityState::ProcessPresent && row.process_count == Some(1)));
}
pub fn inspect(paths: &Paths, tool: CliTool) -> Result<CliMaintenanceInspection, CoreError> {
    let activity = activity::one(paths, tool, false);
    // Explicit review, not a periodic poll. Keep the exclusive gate across
    // every version probe and issuance; if unavailable do not launch a CLI.
    let gate = activity::gate(paths, tool, true);
    let correct_root = activity::data_root(paths).is_ok();
    let legacy = if gate.is_ok() && activity.state == CliActivityState::IdleObserved && correct_root
    {
        activity::lock_legacy(paths, tool).ok()
    } else {
        None
    };
    let can_probe = legacy.is_some()
        && activity::one(paths, tool, true).state == CliActivityState::IdleObserved;
    let found = if can_probe {
        install::inspect(paths, tool)
    } else {
        install::metadata_only(tool)
    };
    let mut result = CliMaintenanceInspection {
        tool,
        installed: found.installed,
        version: found.version.clone(),
        executable: found
            .path
            .as_ref()
            .and_then(|p| p.to_str())
            .map(str::to_owned),
        install_source: found.source,
        update_method: found.method,
        activity,
        reason: found.reason,
        reviewed_binding: None,
    };
    if let Some(plan) = &found.plan {
        if can_probe && activity::one(paths, tool, true).state == CliActivityState::IdleObserved {
            match activity::data_root(paths) {
                Ok(_) => result.reviewed_binding = Some(plan.binding(paths, tool)?),
                Err(_) => {
                    result.reason = Some(
                        "CLI update requires the OS user's default profile and data directory"
                            .into(),
                    )
                }
            }
        } else {
            result.reason = Some(match (tool,result.activity.state) {
                (CliTool::Agy, CliActivityState::ProcessPresent) => "An AGY application, CLI or server process is present. This does not prove whether a turn is active. Stop it yourself only when safe; LoginFerry will not stop or restart the server as part of a CLI update.",
                (_, CliActivityState::ManagedBusy) => "A managed task or account operation has not finished. Wait for it to finish and inspect again.",
                (_, CliActivityState::ProcessPresent) => "A matching CLI process is present. Its current turn activity is not known; close it when safe and inspect again.",
                _ => "The CLI's idle state cannot be confirmed. Another LoginFerry CLI, Host/Agent, older controller, or unrelated wrapper may be running. Temporarily stop only your own verified task if safe, then inspect again; LoginFerry will not stop it automatically.",
            }.into());
        }
    } else if !can_probe && result.installed != Some(false) {
        result.reason=Some(if !correct_root {"CLI update requires the OS user's default profile and data directory"}else{match (tool,result.activity.state) {
            (CliTool::Agy,CliActivityState::ProcessPresent)=>"An AGY application, CLI or server process is present. Its active turns are not known; LoginFerry will not stop or restart it.",
            (_,CliActivityState::ManagedBusy)=>"A managed task or maintenance operation has not finished. Wait and inspect again.",
            (_,CliActivityState::ProcessPresent)=>"A matching CLI process is present; close it when safe and inspect again.",
            _=>"CLI idle state or maintenance gate could not be confirmed (another LoginFerry CLI, Host/Agent, or external wrapper may be running); no version probe was launched. Pause only your own task if safe and inspect again.",
        }}.into());
    }
    Ok(result)
}

/// A binding is a precondition, not authorization. The caller must present a
/// confirmation first. An old or uncertain reply never starts another update.
pub fn upgrade(
    paths: &Paths,
    tool: CliTool,
    reviewed_binding: &str,
) -> Result<CliUpgradeResult, CoreError> {
    // No updater process can start before the exact current source and version
    // match what was shown to the user, and both the common and legacy gates agree.
    if !install::valid_binding(reviewed_binding) {
        return Err(CoreError::blocked(
            "Invalid or expired CLI update review; inspect again",
        ));
    }
    activity::data_root(paths)?;
    let _gate = activity::gate(paths, tool, true)?;
    if !install::issued_review_exists(paths, tool, reviewed_binding)? {
        return Err(CoreError::blocked("This CLI update review was not issued, expired or has already been used; inspect again"));
    }
    let _legacy = activity::lock_legacy(paths, tool)?;
    if activity::one(paths, tool, true).state != CliActivityState::IdleObserved {
        return Err(CoreError::blocked(
            "A CLI process is running or its idle state cannot be confirmed",
        ));
    }
    let initial = install::inspect(paths, tool);
    let plan = initial.plan.ok_or_else(|| {
        CoreError::blocked("No verified installer for this CLI; use its owning installer manually")
    })?;
    if !plan.matches(paths, tool, reviewed_binding)? {
        return Err(CoreError::blocked(
            "CLI path, package, manager or version changed; inspect again",
        ));
    }
    if activity::one(paths, tool, true).state != CliActivityState::IdleObserved {
        return Err(CoreError::blocked(
            "A CLI process is running or its idle state cannot be confirmed",
        ));
    }
    // Re-read the selected source after all managed locks are held. Never fall
    // back to PATH command names nor retry a failed installer.
    let again = install::inspect(paths, tool);
    let now = again
        .plan
        .ok_or_else(|| CoreError::blocked("CLI installation changed"))?;
    if now != plan || !now.matches(paths, tool, reviewed_binding)? {
        return Err(CoreError::blocked(
            "CLI installation changed; inspect again",
        ));
    }
    if activity::one(paths, tool, true).state != CliActivityState::IdleObserved {
        return Err(CoreError::blocked(
            "A CLI process appeared during update preflight",
        ));
    }
    install::consume_review(paths, tool, reviewed_binding, &now)?;
    if activity::one(paths, tool, true).state != CliActivityState::IdleObserved {
        return Err(CoreError::blocked(
            "A CLI process appeared before dispatch; inspect again",
        ));
    }
    let previous_version = now.version.clone();
    now.run(tool)?;
    let after = install::inspect(paths, tool);
    let verified = after.plan.ok_or_else(|| CoreError::CommandFailed("The installer returned, but the same installation could not be verified. Inspect the CLI before another update.".into()))?;
    if !now.same_installation(&verified) {
        return Err(CoreError::CommandFailed("The installer returned, but the resulting installation does not match the reviewed source. Inspect it before another update.".into()));
    }
    if install::version_less(&verified.version, &previous_version) {
        return Err(CoreError::CommandFailed("The reported CLI version is older than before the update; inspect it before another update".into()));
    }
    Ok(CliUpgradeResult {
        tool,
        changed: previous_version != verified.version,
        previous_version,
        version: verified.version,
        install_source: match verified.method {
            CliUpdateMethod::Npm => CliInstallSource::OfficialNpm,
            CliUpdateMethod::NativeAgy => CliInstallSource::OfficialAgy,
            _ => return Err(CoreError::Internal("Unexpected CLI update method".into())),
        },
    })
}
