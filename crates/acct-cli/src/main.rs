mod args;
mod display;
mod peer;
mod web;

use std::{env, ffi::OsString, process};

use acct_core::{
    app::{self, AccountRequest, BatchResult},
    codex::{headless::RunTarget, service::SwitchOptions},
    paths::{PathOverrides, Paths},
    redact::{redact_text, redact_value},
    schedule::WarmupScheduleRequest,
    CoreError,
};
use acct_protocol::{safe_agy_action_url, Envelope, ErrorInfo, ExitCode, HostEvidence, HostInfo};
use args::{Accounts, Cli, Command, Run, Switch};
use chrono::{SecondsFormat, Utc};
use clap::error::ErrorKind;
use serde::Serialize;
use serde_json::Value;

fn maintenance_tool(tool: args::ManagedTool) -> acct_protocol::maintenance_cli::CliTool {
    use acct_protocol::maintenance_cli::CliTool;
    match tool {
        args::ManagedTool::Codex => CliTool::Codex,
        args::ManagedTool::Agy => CliTool::Agy,
        args::ManagedTool::Pi => CliTool::Pi,
    }
}

fn main() {
    process::exit(execute());
}

fn execute() -> i32 {
    let raw: Vec<_> = env::args_os().collect();
    let cli = match Cli::try_parse_checked_from(&raw) {
        Ok(cli) => cli,
        Err(error) => return parse_error(error, &raw),
    };
    let name = cli.command.name();
    let output = Output {
        name,
        json: cli.json,
    };
    if cli.verbose {
        eprintln!("acct: {name}");
    }
    if matches!(&cli.command, Command::Device(args::Device::Inspect)) {
        // This is capability/bootstrap evidence, not a credential or provider
        // status probe. A bad profile/data/desktop path cannot hide it.
        return output.result(Ok(acct_protocol::DeviceInspectData {
            cli_version: env!("CARGO_PKG_VERSION").into(),
            independent_providers: 1,
            codex_switch_intent: 1,
            agy_switch_intent: 1,
            recovery_inspection: 2,
            codex_resume_lease: 1,
        }));
    }
    let independent_codex = match &cli.command {
        Command::Jobs(
            args::Jobs::ResumeLeaseInspect
            | args::Jobs::ResumeLeaseRelease { .. }
            | args::Jobs::ResumeSupervise { .. },
        ) => Some(true),
        Command::SwitchIntent(args::SwitchIntent::Agy(_))
        | Command::Host(_)
        | Command::Agent(_) => Some(false),
        Command::Status {
            independent_providers: true,
            ..
        } => Some(true),
        Command::Accounts(Accounts::List {
            provider: Some(provider),
            disk_only: true,
        })
        | Command::Recovery(
            args::Recovery::Inspect { provider } | args::Recovery::Apply { provider, .. },
        ) => Some(matches!(provider, args::Provider::Codex)),
        _ => None,
    };
    let overrides = PathOverrides {
        data_dir: cli.data_dir,
        codex_home: cli.codex_home,
        config: cli.config,
    };
    let paths = match independent_codex {
        Some(codex_requested) => Paths::resolve_independent(overrides, codex_requested),
        None => Paths::resolve(overrides).map(|paths| (paths, false)),
    };
    if let Command::Run(run) = cli.command {
        let (provider, args) = match run {
            Run::Codex(args) => (RunProvider::Codex, args),
            Run::Agy { args, timeout_secs } => (RunProvider::Agy(timeout_secs), args),
        };
        return execute_run(
            paths.map(|(paths, _)| paths),
            provider,
            args.alias.as_deref(),
            args.for_job.as_deref(),
            args.no_job_bind,
            &args.command,
        );
    }
    let (paths, codex_path_unavailable) = match paths {
        Ok(resolved) => resolved,
        Err(error) => return output.failure(error),
    };
    if codex_path_unavailable
        && matches!(
            &cli.command,
            Command::Recovery(args::Recovery::Apply {
                provider: args::Provider::Codex,
                ..
            }) | Command::Jobs(
                args::Jobs::ResumeLeaseInspect
                    | args::Jobs::ResumeLeaseRelease { .. }
                    | args::Jobs::ResumeSupervise { .. }
            )
        )
    {
        return output.failure(CoreError::InvalidConfig(
            "Selected Codex home unavailable; inspect the original context".into(),
        ));
    }
    // The owner-bound core supervisor inherits the original operation, not a
    // second public launch. Its core lifetime owns the exact lease; never route
    // through a fallback, a second independent maintenance dispatch, or JSON.
    if let Command::Jobs(args::Jobs::ResumeSupervise { id }) = &cli.command {
        return match acct_core::codex::resume::supervise(&paths, id) {
            Ok(()) => ExitCode::Success as i32,
            Err(error) => output.failure(error),
        };
    }
    // Every managed provider launcher/mutator cooperates with the same per-user
    // maintenance lock. Read-only inventory and peer heartbeat do not acquire it.
    let _maintenance_guards = match managed_guards(&paths, &cli.command) {
        Ok(guards) => guards,
        Err(error) => return output.failure(error),
    };
    match cli.command {
        Command::Device(_) => unreachable!("device inspect handled before provider paths"),
        Command::Recovery(args::Recovery::Inspect { provider }) => {
            let provider: acct_protocol::AccountProvider = provider.into();
            let inspection =
                if provider == acct_protocol::AccountProvider::Codex && codex_path_unavailable {
                    app::recovery_inspect::unknown(provider)
                } else {
                    app::recovery_inspect::inspect(&paths, provider)
                };
            output.result(Ok(inspection))
        }
        Command::Recovery(args::Recovery::Apply {
            provider,
            review_binding,
        }) => output.result(app::recovery_inspect::apply(
            &paths,
            provider.into(),
            &review_binding,
        )),
        Command::Status {
            overview: true,
            independent_providers: true,
            ..
        } => output.result(Ok(app::overview_independent(
            &paths,
            codex_path_unavailable,
        ))),
        Command::Status {
            overview: true,
            provider_errors: true,
            ..
        } => output.result(app::overview_with_provider_errors(&paths)),
        Command::Status {
            overview: true,
            provider_errors: false,
            ..
        } => output.result(app::overview(&paths)),
        Command::Status {
            overview: false, ..
        } => output.result(app::status(&paths)),
        Command::SwitchIntent(args::SwitchIntent::Agy(intent)) => match intent {
            args::AgySwitchIntent::Prepare(selection) => {
                output.result(app::agy_switch_intent::prepare(&paths, selection.request()))
            }
            args::AgySwitchIntent::Commit { id } => {
                output.result(app::agy_switch_intent::commit(&paths, &id))
            }
            args::AgySwitchIntent::Inspect { id } => {
                output.result(app::agy_switch_intent::inspect(&paths, &id))
            }
        },
        Command::SwitchIntent(args::SwitchIntent::Codex(intent)) => match intent {
            args::CodexSwitchIntent::Prepare(selection) => {
                output.result(app::switch_intent::prepare(&paths, selection.request()))
            }
            args::CodexSwitchIntent::Commit { id } => {
                output.result(app::switch_intent::commit(&paths, &id))
            }
            args::CodexSwitchIntent::Inspect { id } => {
                output.result(app::switch_intent::inspect(&paths, &id))
            }
        },
        Command::BatchSwitch(args::BatchSwitch::Prepare { scope, from, to }) => {
            let scope = match scope {
                args::BatchScope::Desktop => acct_protocol::AccountScope::Desktop,
                args::BatchScope::Headless => acct_protocol::AccountScope::Headless,
            };
            output.result(app::batch_switch::prepare(&paths, scope, &from, &to))
        }
        Command::BatchSwitch(args::BatchSwitch::Commit { confirm }) => {
            output.result(app::batch_switch::commit(&paths, &confirm))
        }
        Command::Doctor => output.result(Ok(app::doctor(&paths))),
        Command::Activity => {
            output.result(Ok(acct_core::maintenance_cli::activity_snapshot(&paths)))
        }
        Command::Maintenance(args::Maintenance::Inspect { tool }) => output.result(
            acct_core::maintenance_cli::inspect(&paths, maintenance_tool(tool)),
        ),
        Command::Maintenance(args::Maintenance::Upgrade { tool, confirm }) => output.result(
            acct_core::maintenance_cli::upgrade(&paths, maintenance_tool(tool), &confirm),
        ),
        Command::Credentials(args::Credentials::AgyLayout) => {
            output.result(Ok(acct_core::agy::credential_layout(&paths)))
        }
        Command::Credentials(args::Credentials::AgyRepairTargets) => {
            #[cfg(windows)]
            {
                output.result(acct_core::agy::windows_repair::list_repair_targets(&paths))
            }
            #[cfg(not(windows))]
            {
                output.failure(CoreError::InvalidArgs(
                    "AGY saved-grant conflict repair is only supported on Windows".into(),
                ))
            }
        }
        Command::Credentials(args::Credentials::AgyRepairPrepare { credential }) => {
            #[cfg(windows)]
            {
                output.result(acct_core::agy::windows_repair::prepare_repair(
                    &paths,
                    &credential,
                ))
            }
            #[cfg(not(windows))]
            {
                let _ = credential;
                output.failure(CoreError::InvalidArgs(
                    "AGY saved-grant conflict repair is only supported on Windows".into(),
                ))
            }
        }
        Command::Credentials(args::Credentials::AgyRepairApply { confirm }) => {
            #[cfg(windows)]
            {
                output.result(acct_core::agy::windows_repair::apply_repair(
                    &paths, &confirm,
                ))
            }
            #[cfg(not(windows))]
            {
                let _ = confirm;
                output.failure(CoreError::InvalidArgs(
                    "AGY saved-grant conflict repair is only supported on Windows".into(),
                ))
            }
        }
        Command::Host(host) => peer::host(&paths, output, host),
        Command::Agent(agent) => peer::agent(&paths, output, agent),
        Command::Web {
            port,
            host_overview,
        } => match web::run(paths, port, cli.json, host_overview) {
            Ok(()) => 0,
            Err(error) => output.failure(error),
        },
        Command::Quota {
            target,
            account,
            gateway,
            scope,
            offline,
            direct,
            timeout_secs,
        } => output.batch(app::quota_in_mode(
            &paths,
            target.into(),
            &account,
            scope.into(),
            if direct {
                app::QuotaMode::Direct
            } else if offline {
                app::QuotaMode::Offline
            } else {
                app::QuotaMode::Native
            },
            timeout_secs,
            &gateway,
        )),
        Command::Warmup(args::Warmup::Codex {
            aliases,
            all,
            timeout_secs,
            jitter_mins,
            after_reset,
            fleet_tick,
            manual,
        }) => output.batch(acct_core::schedule::run_warmup(
            &paths,
            acct_core::schedule::WarmupInvocation {
                aliases: &aliases,
                all,
                jitter: jitter_mins,
                timeout: timeout_secs,
                after_reset,
                ticket: fleet_tick.as_deref(),
                manual,
            },
        )),
        Command::Jobs(args::Jobs::RecoverAgy { alias, .. }) => {
            output.result(acct_core::agy::slots::recover_run(&paths, &alias))
        }
        Command::Jobs(args::Jobs::HandoffAgy {
            from,
            to,
            conversation,
            undo,
            resolve_only,
            require_consumer,
        }) => {
            use acct_core::agy::slots::handoff::{transfer, Action};
            let action = if undo {
                Action::Undo
            } else if resolve_only {
                Action::Resolve
            } else {
                Action::Copy
            };
            output.result(transfer(
                &paths,
                &from,
                &to,
                &conversation,
                action,
                require_consumer,
            ))
        }
        Command::Jobs(args::Jobs::DesktopPlan { target }) => {
            output.result(acct_core::codex::resume::plan(&paths, &target))
        }
        Command::Jobs(args::Jobs::DesktopResume {
            require_resume_lease: _,
            target,
            thread,
            turn,
            confirmation,
            local_handoff,
        }) => output.result(validate_local_handoff(local_handoff).and_then(|()| {
            acct_core::codex::resume::execute(&paths, &target, &thread, &turn, &confirmation)
        })),
        Command::Jobs(args::Jobs::ResumeLeaseInspect) => {
            output.result(inspect_resume_lease(&paths))
        }
        Command::Jobs(args::Jobs::ResumeLeaseRelease {
            review_binding,
            confirmed_stopped,
        }) => output.result(release_resume_lease(
            &paths,
            &review_binding,
            confirmed_stopped,
        )),
        Command::Jobs(args::Jobs::ResumeSupervise { .. }) => {
            unreachable!("owner-bound worker handled before public gate")
        }
        Command::Jobs(args::Jobs::List { limit }) => output.result(app::jobs_list(&paths, limit)),
        Command::Jobs(args::Jobs::Resume {
            job_id,
            offline,
            timeout_secs,
        }) => output.result(app::jobs_resume(&paths, &job_id, offline, timeout_secs)),
        Command::Schedule(args::Schedule::Warmup(args::ScheduleWarmup::Status)) => {
            output.result(app::schedule_warmup_status(&paths))
        }
        Command::Schedule(args::Schedule::Warmup(args::ScheduleWarmup::Fleet {
            role,
            expect_instance,
            expect_authority,
        })) => output.result(acct_core::schedule::configure_warmup_fleet(
            &paths,
            &role,
            &expect_instance,
            (expect_authority != "none").then_some(expect_authority.as_str()),
        )),
        Command::Schedule(args::Schedule::Warmup(args::ScheduleWarmup::Enable {
            after_reset,
            interval_mins,
            jitter_mins,
            cron,
            accounts,
            all,
            expect_targets_json,
        })) => output.result(app::schedule_warmup_enable(
            &paths,
            WarmupScheduleRequest {
                after_reset,
                interval_mins,
                jitter_mins,
                cron,
                accounts,
                all,
                // Checked parser already rejects malformed proof. Still fail
                // closed instead of dropping a supplied but invalid binding.
                expected_targets: match expect_targets_json {
                    Some(raw) => match acct_protocol::parse_warmup_target_expectations(&raw) {
                        Some(targets) => Some(targets),
                        None => {
                            return output.failure(CoreError::InvalidArgs(
                                "Invalid confirmed warmup targets".into(),
                            ));
                        }
                    },
                    None => None,
                },
            },
        )),
        Command::Schedule(args::Schedule::Warmup(args::ScheduleWarmup::Disable)) => {
            output.result(app::schedule_warmup_disable(&paths))
        }
        Command::Schedule(args::Schedule::Warmup(args::ScheduleWarmup::RecoveryAck {
            expect_instance,
            transition_id,
        })) => output.result(acct_core::schedule::warmup_recovery_ack(
            &paths,
            &expect_instance,
            &transition_id,
        )),
        Command::Wakeup(args::Wakeup::Plan {
            offline,
            timeout_secs,
        }) => output.result(app::wakeup_plan(&paths, offline, timeout_secs)),
        Command::Backup(action) => {
            use acct_core::backup;
            if matches!(action, args::Backup::List) {
                return output.result(backup::list(&paths));
            }
            let result = backup::passphrase_from_stdin().and_then(|passphrase| match action {
                args::Backup::List => unreachable!(),
                args::Backup::Create { provider, .. } => {
                    backup::create(&paths, provider.into(), &passphrase)
                }
                args::Backup::Check { name, .. } => {
                    backup::inspect(&paths, &name, &passphrase, false)
                }
                args::Backup::Restore { name, .. } => {
                    backup::inspect(&paths, &name, &passphrase, true)
                }
            });
            match result {
                Ok(data) if data.codex_restore_partial() => output.write(Some(data),ExitCode::PartialFailure,Vec::new(),Some(ErrorInfo {code:"CODEX_BACKUP_RESTORE_PARTIAL".into(),message:"Some Codex restore writes were not confirmed. Recheck the backup and account list before continuing".into(),details:None})),
                other => output.result(other),
            }
        }
        Command::Settings(args::Settings::AgyRetry {
            enabled,
            timeout_secs,
        }) => {
            use acct_core::agy::slots::{retry_settings, set_retry_settings};
            output.result(match enabled.zip(timeout_secs) {
                Some((enabled, timeout_secs)) => set_retry_settings(
                    &paths,
                    acct_protocol::AgyRetrySettings {
                        enabled,
                        timeout_secs,
                    },
                ),
                None => retry_settings(&paths),
            })
        }
        Command::Accounts(accounts) => {
            execute_accounts(&paths, output, accounts, codex_path_unavailable)
        }
        Command::Switch(Switch::Codex {
            alias,
            scope,
            source_owner,
            state_backend,
            dry_run,
        }) => output.result(app::switch_codex(
            &paths,
            &alias,
            scope.into(),
            SwitchOptions {
                dry_run,
                source_owner: source_owner.as_deref(),
                state_backend: state_backend.map(Into::into),
            },
        )),
        Command::Switch(Switch::Agy {
            alias,
            force_stop_external,
            dry_run,
        }) => output.result(app::switch_agy(
            &paths,
            &alias,
            force_stop_external,
            dry_run,
        )),
        Command::Recover { provider } => {
            output.result(app::recover(&paths, provider.map(Into::into)))
        }
        Command::Service(args::Service::Agy { action, lines }) => {
            if matches!(action, args::ServiceAction::Upgrade) {
                output.failure(CoreError::blocked("AGY CLI updates now require installation/activity inspection: use acct maintenance inspect agy --json, then maintenance upgrade agy --confirm <reviewed-binding> (or Settings / Maintenance)."))
            } else {
                output.result(app::service_agy(&paths, action.into(), lines))
            }
        }
        Command::Service(args::Service::Codex {
            action,
            local_handoff,
        }) => output.result(validate_local_handoff(local_handoff).and_then(|()| {
            if local_handoff && !matches!(action, args::CodexServiceAction::Start) {
                return Err(CoreError::InvalidArgs(
                    "Local lifecycle handoff is only supported for service start".into(),
                ));
            }
            app::service_codex(&paths, action.into())
        })),
        Command::Run(_) => unreachable!("run handled above"),
    }
}

// Choose only the harness whose native executable or managed credentials can
// actually be affected. "all" and provider auto-recovery genuinely span both.
fn validate_local_handoff(requested: bool) -> Result<(), CoreError> {
    let marked =
        std::env::var_os("LOGIN_FERRY_LOCAL_HANDOFF").as_deref() == Some(std::ffi::OsStr::new("1"));
    validate_local_handoff_policy(requested, marked)
}
fn validate_local_handoff_policy(requested: bool, marked: bool) -> Result<(), CoreError> {
    if requested != marked {
        return Err(CoreError::blocked(
            "Local lifecycle handoff is not established for this invocation; use the paired LoginFerry desktop and acct versions",
        ));
    }
    Ok(())
}

// Dynamic job/backup operations acquire their exact binding inside core,
// while Web acquires gates per authenticated provider-affecting request.
fn inspect_resume_lease(
    paths: &Paths,
) -> Result<acct_protocol::DesktopResumeLeaseInspection, CoreError> {
    let inspection = acct_core::codex::resume_lease::inspect(paths)?;
    if !acct_protocol::valid_desktop_resume_lease_inspection(&inspection) {
        return Err(CoreError::Internal("Invalid desktop resume lease inspection; preserve the original context and inspect again".into()));
    }
    Ok(inspection)
}

fn release_resume_lease(
    paths: &Paths,
    review_binding: &str,
    confirmed_stopped: bool,
) -> Result<acct_protocol::DesktopResumeLeaseReleaseReceipt, CoreError> {
    acct_core::codex::resume_lease::release(paths, review_binding, confirmed_stopped)?;
    // This is only acknowledgement of the reviewed release, not a new
    // inspection or proof of previous turn success.
    Ok(acct_protocol::DesktopResumeLeaseReleaseReceipt {
        review_binding: review_binding.into(),
        released: true,
    })
}

fn managed_scope(command: &Command) -> &'static [acct_protocol::maintenance_cli::CliTool] {
    use acct_protocol::maintenance_cli::CliTool as T;
    fn provider_scope(provider: args::Provider) -> &'static [T] {
        match provider {
            args::Provider::Codex => &[T::Codex],
            args::Provider::Agy => &[T::Agy],
        }
    }
    match command {
        Command::Warmup(_)
        | Command::BatchSwitch(_)
        | Command::SwitchIntent(args::SwitchIntent::Codex(
            args::CodexSwitchIntent::Prepare(_) | args::CodexSwitchIntent::Commit { .. },
        ))
        | Command::Switch(Switch::Codex { .. })
        | Command::Service(args::Service::Codex { .. })
        | Command::Jobs(
            args::Jobs::DesktopPlan { .. }
            | args::Jobs::DesktopResume { .. }
            | args::Jobs::ResumeLeaseRelease { .. },
        ) => &[T::Codex],
        Command::SwitchIntent(args::SwitchIntent::Agy(
            args::AgySwitchIntent::Prepare(_) | args::AgySwitchIntent::Commit { .. },
        ))
        | Command::Switch(Switch::Agy { .. })
        | Command::Service(args::Service::Agy { .. })
        | Command::Jobs(args::Jobs::RecoverAgy { .. } | args::Jobs::HandoffAgy { .. })
        | Command::Credentials(
            args::Credentials::AgyRepairTargets
            | args::Credentials::AgyRepairPrepare { .. }
            | args::Credentials::AgyRepairApply { .. },
        ) => &[T::Agy],
        Command::Accounts(
            Accounts::Login { provider, .. }
            | Accounts::Verify { provider, .. }
            | Accounts::Save { provider, .. }
            | Accounts::SaveIfNew { provider }
            | Accounts::Import { provider, .. }
            | Accounts::Rename { provider, .. }
            | Accounts::Remove { provider, .. },
        )
        | Command::Backup(args::Backup::Create { provider, .. })
        | Command::Recovery(args::Recovery::Apply { provider, .. }) => provider_scope(*provider),
        Command::Quota { target, .. } => match target {
            args::QuotaTarget::All => &[T::Codex, T::Agy],
            args::QuotaTarget::Codex => &[T::Codex],
            args::QuotaTarget::Agy => &[T::Agy],
            args::QuotaTarget::Magpie => &[],
        },
        Command::Recover {
            provider: Some(provider),
        } => provider_scope(*provider),
        Command::Doctor
        | Command::Recover { provider: None }
        | Command::Wakeup(args::Wakeup::Plan { offline: false, .. }) => &[T::Codex, T::Agy],
        _ => &[],
    }
}

#[cfg(not(test))]
type ManagedGuard = acct_core::maintenance_cli::MaintenanceRunGuard;
#[cfg(test)]
type ManagedGuard = std::fs::File;

fn managed_gate(
    paths: &Paths,
    tool: acct_protocol::maintenance_cli::CliTool,
) -> Result<ManagedGuard, CoreError> {
    #[cfg(not(test))]
    {
        acct_core::maintenance_cli::managed_run_guard(paths, tool)
    }
    #[cfg(test)]
    {
        fixture_gate(paths, tool, false)
    }
}

// Binary unit tests must not create or lock the real OS user's maintenance
// directory (acct-core is a non-test dependency here). Exercise the same
// shared/exclusive File lock semantics inside the test's own temp directory.
#[cfg(test)]
fn fixture_gate(
    paths: &Paths,
    tool: acct_protocol::maintenance_cli::CliTool,
    exclusive: bool,
) -> Result<ManagedGuard, CoreError> {
    use std::fs::{self, OpenOptions};
    let fixture = paths
        .codex_accounts_root
        .parent()
        .and_then(std::path::Path::parent)
        .ok_or_else(|| CoreError::blocked("Missing gate fixture root"))?
        .canonicalize()?;
    let temp = std::env::temp_dir().canonicalize()?;
    if fixture == temp || !fixture.starts_with(&temp) {
        return Err(CoreError::blocked(
            "Gate fixture is not an isolated temporary directory",
        ));
    }
    let dir = fixture.join(".acct-cli-test-gates");
    fs::create_dir_all(&dir)?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(dir.join(format!("{}.lock", tool.as_str())))?;
    let lock = if exclusive {
        file.try_lock()
    } else {
        file.try_lock_shared()
    };
    match lock {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => Err(CoreError::blocked(
            "CLI maintenance or a managed operation is already running",
        )),
        Err(fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

fn managed_guards(paths: &Paths, command: &Command) -> Result<Vec<ManagedGuard>, CoreError> {
    managed_scope(command)
        .iter()
        .map(|t| managed_gate(paths, *t))
        .collect()
}

fn execute_run(
    paths: Result<Paths, CoreError>,
    provider: RunProvider,
    alias: Option<&str>,
    for_job: Option<&str>,
    no_job_bind: bool,
    command: &[OsString],
) -> i32 {
    let result = paths.and_then(|paths| {
        use acct_protocol::maintenance_cli::CliTool;
        let _managed = managed_gate(
            &paths,
            match provider {
                RunProvider::Codex => CliTool::Codex,
                RunProvider::Agy(_) => CliTool::Agy,
            },
        )?;
        let target = match (alias, for_job) {
            (Some(alias), None) => RunTarget::Alias(alias),
            (None, Some(job)) => RunTarget::ForJob(job),
            _ => {
                return Err(CoreError::InvalidArgs(
                    "Specify an alias or --for-job".into(),
                ));
            }
        };
        match provider {
            RunProvider::Codex => app::run_codex(&paths, target, no_job_bind, command),
            RunProvider::Agy(seconds) => {
                #[cfg(unix)]
                acct_core::agy::slots::install_cli_cancellation()?;
                match seconds {
                    Some(seconds) => {
                        app::run_agy_with_timeout(&paths, target, no_job_bind, command, seconds)
                    }
                    None => app::run_agy(&paths, target, no_job_bind, command),
                }
            }
        }
    });
    match result {
        Ok(run) => {
            if let Some(error) = run.token_persistence_error {
                let tool = match provider {
                    RunProvider::Codex => "Codex",
                    RunProvider::Agy(_) => "AGY",
                };
                eprintln!(
                    "acct: could not confirm the {tool} login state after the command [{}]: {error}",
                    error.code()
                );
            }
            if let Some(error) = run.binding_error {
                eprintln!("acct: could not save job binding. {error}");
            }
            run.exit_code
        }
        Err(error) => {
            eprintln!("acct: {}: {error}", error.code());
            error.exit_code() as i32
        }
    }
}

#[derive(Clone, Copy)]
enum RunProvider {
    Codex,
    Agy(Option<u64>),
}

fn execute_accounts(
    paths: &Paths,
    output: Output,
    command: Accounts,
    codex_path_unavailable: bool,
) -> i32 {
    let (provider, request) = match &command {
        Accounts::List {
            provider,
            disk_only,
        } => {
            if *disk_only {
                let Some(provider) = provider.map(Into::into) else {
                    return output.failure(CoreError::InvalidArgs(
                        "Disk-only account list requires an explicit provider".into(),
                    ));
                };
                if provider == acct_protocol::AccountProvider::Codex && codex_path_unavailable {
                    return output.failure(CoreError::InvalidConfig(
                        "Selected Codex home unavailable".into(),
                    ));
                }
                return output.result(app::accounts_list_from_disk(paths, provider));
            }
            return output.result(app::accounts_list(paths, provider.map(Into::into)));
        }
        Accounts::AuditCodexGrants => {
            if !output.json {
                return output.failure(CoreError::InvalidArgs(
                    "The one-time grant diagnostic requires --json and a private stdin pipe".into(),
                ));
            }
            return output.result(read_grant_challenge().and_then(|mut challenge| {
                let result = acct_core::codex::grants::audit_grants(paths, &challenge);
                challenge.fill(0);
                result
            }));
        }
        Accounts::Login {
            provider,
            alias,
            scope,
            expect_new,
            expected_owner,
            codex_device_auth,
            agy,
        } => {
            let billing = match agy.billing() {
                Ok(value) => value,
                Err(message) => return output.failure(CoreError::InvalidArgs(message.into())),
            };
            (
                *provider,
                AccountRequest::Login {
                    alias,
                    scope: (*scope).into(),
                    json: output.json,
                    expect_new: *expect_new,
                    expected_owner: expected_owner.as_deref(),
                    codex_device_auth: *codex_device_auth,
                    agy_billing: billing,
                    agy_expected_identity: agy.agy_expected_identity.as_deref(),
                    agy_region_from: agy.agy_region_from.as_deref(),
                    agy_attempt: agy.agy_attempt.as_deref(),
                    agy_no_browser: agy.no_browser,
                },
            )
        }
        Accounts::LoginReceipt {
            provider: _,
            attempt,
        } => {
            return output.result(app::agy_login_receipt(paths, attempt));
        }
        Accounts::AgyProjectNote {
            project_id,
            name,
            clear: _,
        } => {
            return output.result(app::agy_project_note(paths, project_id, name.as_deref()));
        }
        Accounts::SaveIfNew { provider } => {
            return output.result(app::account_save_if_new(paths, (*provider).into()));
        }
        Accounts::Save {
            provider,
            alias,
            scope,
            expected_login,
        } => (
            *provider,
            AccountRequest::Save {
                alias,
                scope: (*scope).into(),
                expected_login: expected_login.as_deref(),
            },
        ),
        Accounts::Import {
            provider,
            path,
            alias,
        } => (
            *provider,
            AccountRequest::Import {
                path,
                alias: alias.as_deref(),
            },
        ),
        Accounts::Verify {
            provider,
            alias,
            scope,
        } => (
            *provider,
            AccountRequest::Verify {
                alias,
                scope: (*scope).map(Into::into),
            },
        ),
        Accounts::Rename {
            provider,
            old,
            new,
            scope,
        } => (
            *provider,
            AccountRequest::Rename {
                old,
                new,
                scope: (*scope).map(Into::into),
            },
        ),
        Accounts::Remove {
            provider,
            alias,
            scope,
        } => (
            *provider,
            AccountRequest::Remove {
                alias,
                scope: (*scope).map(Into::into),
            },
        ),
    };
    output.result(app::account(paths, provider.into(), request))
}

fn read_grant_challenge() -> Result<[u8; 32], CoreError> {
    use std::io::{IsTerminal, Read};
    let input = std::io::stdin();
    if input.is_terminal() {
        return Err(CoreError::InvalidArgs(
            "Provide a fresh random grant challenge through a private pipe".into(),
        ));
    }
    let mut bytes = Vec::with_capacity(67);
    input.lock().take(67).read_to_end(&mut bytes)?;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    let result = (|| {
        if bytes.len() != 64 {
            return Err(CoreError::InvalidArgs(
                "Grant challenge must be exactly 64 hexadecimal characters".into(),
            ));
        }
        let invalid = || CoreError::InvalidArgs("Grant challenge is not hexadecimal".into());
        let mut challenge = [0u8; 32];
        for (dest, pair) in challenge.iter_mut().zip(bytes.as_chunks::<2>().0) {
            let hi = char::from(pair[0]).to_digit(16).ok_or_else(invalid)?;
            let lo = char::from(pair[1]).to_digit(16).ok_or_else(invalid)?;
            *dest = (hi * 16 + lo) as u8;
        }
        if challenge.iter().all(|b| *b == 0) {
            return Err(CoreError::InvalidArgs(
                "Grant challenge must be freshly randomized".into(),
            ));
        }
        Ok(challenge)
    })();
    bytes.fill(0);
    result
}

fn parse_error(error: clap::Error, raw: &[OsString]) -> i32 {
    if matches!(
        error.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    ) {
        let _ = error.print();
        return ExitCode::Success as i32;
    }
    let args = raw.iter().skip(1).take_while(|arg| *arg != "--");
    let json = args.clone().any(|arg| arg == "--json");
    let mut positional = args;
    let name = loop {
        let Some(arg) = positional.next().and_then(|arg| arg.to_str()) else {
            break "acct";
        };
        if matches!(arg, "--data-dir" | "--codex-home" | "--config") {
            positional.next();
        } else if !arg.starts_with('-') {
            break Command::known_name(arg).unwrap_or("acct");
        }
    };
    if (json && name != "run") || matches!(name, "switch-intent" | "host" | "agent") {
        // Clap diagnostics can include arbitrary argument values.
        let message = match error.kind() {
            ErrorKind::MissingRequiredArgument => "A required argument is missing",
            ErrorKind::ArgumentConflict => "Conflicting arguments",
            ErrorKind::InvalidSubcommand => "Unknown subcommand",
            ErrorKind::UnknownArgument => "Unknown command or argument",
            ErrorKind::InvalidValue | ErrorKind::ValueValidation => "Invalid argument value",
            _ => "Invalid command arguments",
        };
        Output { name, json }.failure(CoreError::InvalidArgs(format!(
            "{message}. Use --help for usage"
        )))
    } else {
        eprint!("{}", redact_text(&error.to_string(), &[]));
        ExitCode::ConfigOrArgError as i32
    }
}

#[derive(Clone, Copy)]
struct Output {
    name: &'static str,
    json: bool,
}

impl Output {
    fn result<T: Serialize>(self, result: Result<T, CoreError>) -> i32 {
        match result {
            Ok(data) => self.write(Some(data), ExitCode::Success, Vec::new(), None),
            Err(error) => self.failure(error),
        }
    }

    fn batch<T: Serialize>(self, result: Result<BatchResult<T>, CoreError>) -> i32 {
        match result {
            Ok((data, code, warnings, error)) => self.write(Some(data), code, warnings, error),
            Err(error) => self.failure(error),
        }
    }

    fn failure(self, error: CoreError) -> i32 {
        let code = error.exit_code();
        let mut info = error.error_info();
        if let CoreError::PreflightBlocked { details, .. } = error {
            info.details = details;
        }
        self.write::<Value>(None, code, Vec::new(), Some(info))
    }

    fn write<T: Serialize>(
        self,
        data: Option<T>,
        code: ExitCode,
        warnings: Vec<String>,
        mut error: Option<ErrorInfo>,
    ) -> i32 {
        let data = match data.map(serde_json::to_value).transpose() {
            Ok(data) => data.map(redact_output),
            Err(_) => {
                return self.failure(CoreError::Internal(
                    "Could not serialize command results".into(),
                ));
            }
        };
        if let Some(error) = &mut error {
            error.details = error.details.take().map(redact_output);
        }
        if self.json {
            let host = execution_host();
            let at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
            let mut envelope = if let Some(error) = error {
                Envelope::failure(self.name, host, at, error, data)
            } else {
                Envelope::success(
                    self.name,
                    host,
                    at,
                    data.expect("successful result has data"),
                )
            };
            envelope.warnings = warnings;
            println!(
                "{}",
                serde_json::to_string(&envelope).expect("serializable envelope")
            );
        } else {
            if let Some(data) = data {
                display::show(self.name, &data);
            }
            for warning in warnings {
                eprintln!("Warning: {warning}");
            }
            if let Some(error) = error {
                eprintln!("{}: {}", error.code, error.message);
            }
        }
        code as i32
    }
}

// A hostname is presentation metadata, not proof of the device identity.
fn report_hostname(candidates: impl IntoIterator<Item = Option<String>>) -> String {
    candidates
        .into_iter()
        .flatten()
        .map(|name| redact_text(&name, &[]))
        .find(|name| {
            !name.is_empty()
                && name.len() <= 253
                && name
                    .chars()
                    .all(|ch| ch.is_alphanumeric() || matches!(ch, '.' | '_' | '-'))
        })
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(target_os = "linux")]
fn decode_kernel_hostname(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|byte| *byte == 0)?;
    std::str::from_utf8(&bytes[..end]).ok().map(str::to_owned)
}

#[cfg(target_os = "linux")]
fn kernel_hostname() -> Option<String> {
    // Linux/WSL may not export HOSTNAME in non-interactive shells. Read the
    // kernel's current UTS hostname without invoking a command or resolving DNS.
    let mut bytes = [0u8; 254];
    // SAFETY: this writable array is valid for the supplied byte count.
    if unsafe { libc::gethostname(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
        return None;
    }
    decode_kernel_hostname(&bytes)
}

fn execution_hostname() -> String {
    #[cfg(target_os = "linux")]
    let candidates = [kernel_hostname(), env::var("HOSTNAME").ok()];
    #[cfg(not(target_os = "linux"))]
    let candidates = [env::var("COMPUTERNAME").ok(), env::var("HOSTNAME").ok()];
    report_hostname(candidates)
}

fn execution_host() -> HostInfo {
    let (instance_context, principal_context) = app::host_context_fingerprints();
    HostInfo {
        hostname: execution_hostname(),
        os: env::consts::OS.into(),
        arch: env::consts::ARCH.into(),
        evidence: Some(HostEvidence {
            acct_version: env!("CARGO_PKG_VERSION").into(),
            instance_context,
            principal_context,
        }),
    }
}

fn redact_output(value: Value) -> Value {
    let mut redacted = redact_value(value.clone());
    sanitize_action_urls(value, &mut redacted);
    redacted
}

fn sanitize_action_urls(original: Value, redacted: &mut Value) {
    match (original, redacted) {
        (Value::Array(original), Value::Array(redacted)) => {
            for (value, redacted) in original.into_iter().zip(redacted) {
                sanitize_action_urls(value, redacted);
            }
        }
        (Value::Object(original), Value::Object(redacted)) => {
            for (key, value) in original {
                if key.eq_ignore_ascii_case("action_url") {
                    if let Some(url) = value
                        .as_str()
                        .and_then(safe_agy_action_url)
                        .filter(|url| redact_text(url, &[]) == *url)
                    {
                        redacted.insert(key, Value::String(url));
                    } else {
                        redacted.remove(&key);
                    }
                } else if let Some(redacted) = redacted.get_mut(&redact_text(&key, &[])) {
                    sanitize_action_urls(value, redacted);
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::redact_output;

    #[test]
    fn hostname_prefers_native_label_and_does_not_require_environment() {
        use super::report_hostname;
        let label = || Some("fixture-wsl.example".into());
        assert_eq!(report_hostname([label(), None]), "fixture-wsl.example");
        assert_eq!(
            report_hostname([label(), Some("stale-shell-name".into())]),
            "fixture-wsl.example"
        );
        assert_eq!(report_hostname([None, label()]), "fixture-wsl.example");
        assert_eq!(
            report_hostname([label(), Some("changed-shell-name".into())]),
            report_hostname([label(), None])
        );
    }

    #[test]
    fn hostname_rejects_empty_invalid_and_oversized_values() {
        use super::report_hostname;
        for bad in [
            "",
            "bad label",
            "bad\nlabel",
            "person@example.test",
            "sk-synthetic-canary",
            &"x".repeat(254),
        ] {
            assert_eq!(report_hostname([Some(bad.into()), None]), "unknown");
            assert_eq!(
                report_hostname([Some(bad.into()), Some("fixture".into())]),
                "fixture"
            );
        }
        assert_eq!(report_hostname([None, None]), "unknown");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_hostname_requires_a_complete_utf8_value() {
        use super::{decode_kernel_hostname, report_hostname};
        let decoded = decode_kernel_hostname(b"fixture-wsl\0ignored");
        assert_eq!(report_hostname([decoded, None]), "fixture-wsl");
        assert_eq!(decode_kernel_hostname(b"unterminated"), None);
        assert_eq!(decode_kernel_hostname(b"\xff\0"), None);
        assert_eq!(
            report_hostname([decode_kernel_hostname(b"\0"), None]),
            "unknown"
        );
    }

    #[test]
    fn execution_host_reports_version_and_only_domain_separated_context_digests() {
        use acct_protocol::HostRelation;
        let host = super::execution_host();
        let evidence = host.evidence.as_ref().unwrap();
        assert_eq!(evidence.acct_version, env!("CARGO_PKG_VERSION"));
        for digest in [
            evidence.instance_context.as_deref(),
            evidence.principal_context.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            assert!(digest.len() == 64);
            assert!(digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        }
        if let Some(principal) = &evidence.principal_context {
            assert!(evidence.instance_context.is_some());
            assert_ne!(evidence.instance_context.as_ref(), Some(principal));
        }
        let expected =
            if evidence.instance_context.is_some() && evidence.principal_context.is_some() {
                HostRelation::Confirmed
            } else {
                HostRelation::Weak
            };
        assert_eq!(host.relation(&super::execution_host()), expected);
        let wire = serde_json::to_value(&host).unwrap();
        assert!(wire["evidence"]
            .as_object()
            .unwrap()
            .keys()
            .all(|k| matches!(
                k.as_str(),
                "acct_version" | "instance_context" | "principal_context"
            )));
        assert_eq!(
            serde_json::from_value::<acct_protocol::HostInfo>(wire).unwrap(),
            host
        );
    }

    // Acquire real shared/exclusive File locks in a private temp fixture.
    // These tests exercise the executable's actual gating dispatch, not just
    // the selected enum list, and never open the current user's gates.
    #[test]
    fn maintenance_command_gates_only_the_provider_that_will_be_used() {
        use super::{fixture_gate, managed_guards, Cli, CoreError, Paths};
        use acct_protocol::maintenance_cli::CliTool;
        let fixture = tempfile::tempdir().unwrap();
        let paths = Paths::from_dirs(
            fixture.path().join("home"),
            fixture.path().join("data"),
            None,
            None,
        );
        let command = |args: &[&str]| {
            Cli::try_parse_checked_from(std::iter::once("acct").chain(args.iter().copied()))
                .unwrap()
                .command
        };
        let id = "b".repeat(48);
        let recovery_binding = "c".repeat(64);
        let uuid = "3ee10acb-61e2-49b8-a37d-b9527a849749";
        let agy_prepare = [
            "switch-intent",
            "agy",
            "prepare",
            "fixture",
            "--credential-id",
            uuid,
        ];
        let agy_commit = ["switch-intent", "agy", "commit", &id];
        let agy_inspect = ["switch-intent", "agy", "inspect", &id];
        let held_codex = fixture_gate(&paths, CliTool::Codex, true).unwrap();
        for args in [&agy_prepare[..], &agy_commit, &agy_inspect] {
            assert!(managed_guards(&paths, &command(args)).is_ok());
        }
        for args in [
            vec!["switch-intent", "codex", "inspect", &id],
            vec!["device", "inspect"],
            vec!["--json", "status", "--overview", "--independent-providers"],
            vec!["accounts", "list", "codex", "--disk-only"],
            vec!["recovery", "inspect", "codex"],
            vec!["recovery", "inspect", "agy"],
            vec!["recovery", "apply", "agy", &recovery_binding],
            vec!["quota", "agy"],
            vec!["quota", "magpie"],
            vec!["recover", "agy"],
            vec!["credentials", "agy-repair-targets"],
            vec![
                "credentials",
                "agy-repair-prepare",
                "--credential",
                "fixture",
            ],
            vec!["credentials", "agy-repair-apply", "--confirm", "fixture"],
            vec!["jobs", "list"],
            vec!["jobs", "resume-lease-inspect"],
            vec!["jobs", "resume-supervise", &recovery_binding],
            vec!["jobs", "recover-agy", "fixture", "--confirmed-stopped"],
            vec!["wakeup", "plan", "--offline"],
            vec!["web", "--host-overview"],
            vec!["backup", "create", "agy", "--passphrase-stdin"],
            vec!["jobs", "resume", "fixture"],
        ] {
            assert!(
                managed_guards(&paths, &command(&args)).is_ok(),
                "unrelated Codex gate blocked {args:?}"
            );
        }
        for args in [
            vec!["quota", "codex"],
            vec!["quota", "all"],
            vec!["recover", "codex"],
            vec!["recovery", "apply", "codex", &recovery_binding],
            vec!["recover"],
            vec![
                "batch-switch",
                "prepare",
                "desktop",
                "--from",
                "a",
                "--to",
                "b",
            ],
            vec!["batch-switch", "commit", "--confirm", "fixture"],
            vec![
                "switch-intent",
                "codex",
                "prepare",
                "fixture",
                "--scope",
                "headless-default",
            ],
            vec!["switch-intent", "codex", "commit", &id],
            vec!["jobs", "desktop-plan", "fixture"],
            vec!["jobs", "resume-lease-release", &recovery_binding],
            vec!["wakeup", "plan"],
        ] {
            assert!(
                matches!(
                    managed_guards(&paths, &command(&args)),
                    Err(CoreError::PreflightBlocked { .. })
                ),
                "missing exact Codex gate {args:?}"
            );
        }
        drop(held_codex);
        let held_agy = fixture_gate(&paths, CliTool::Agy, true).unwrap();
        assert!(managed_guards(&paths, &command(&agy_inspect)).is_ok());
        for args in [&agy_prepare[..], &agy_commit] {
            assert!(matches!(
                managed_guards(&paths, &command(args)),
                Err(CoreError::PreflightBlocked { .. })
            ));
        }
        assert!(managed_guards(&paths, &command(&["quota", "codex"])).is_ok());
        for args in [
            vec!["jobs", "resume-lease-inspect"],
            vec!["jobs", "resume-supervise", &recovery_binding],
            vec!["jobs", "resume-lease-release", &recovery_binding],
        ] {
            assert!(managed_guards(&paths, &command(&args)).is_ok());
        }
        for args in [
            vec!["device", "inspect"],
            vec!["--json", "status", "--overview", "--independent-providers"],
            vec!["accounts", "list", "agy", "--disk-only"],
            vec!["recovery", "inspect", "codex"],
            vec!["recovery", "inspect", "agy"],
            vec!["recovery", "apply", "codex", &recovery_binding],
        ] {
            assert!(managed_guards(&paths, &command(&args)).is_ok());
        }
        for args in [
            vec![
                "switch-intent",
                "codex",
                "prepare",
                "fixture",
                "--scope",
                "headless-default",
            ],
            vec!["switch-intent", "codex", "commit", &id],
            vec!["switch-intent", "codex", "inspect", &id],
        ] {
            assert!(managed_guards(&paths, &command(&args)).is_ok());
        }
        assert!(matches!(
            managed_guards(&paths, &command(&["quota", "agy"])),
            Err(CoreError::PreflightBlocked { .. })
        ));
        assert!(matches!(
            managed_guards(
                &paths,
                &command(&["recovery", "apply", "agy", &recovery_binding])
            ),
            Err(CoreError::PreflightBlocked { .. })
        ));
        for args in [
            vec!["credentials", "agy-repair-targets"],
            vec![
                "credentials",
                "agy-repair-prepare",
                "--credential",
                "fixture",
            ],
            vec!["credentials", "agy-repair-apply", "--confirm", "fixture"],
        ] {
            assert!(matches!(
                managed_guards(&paths, &command(&args)),
                Err(CoreError::PreflightBlocked { .. })
            ));
        }
        drop(held_agy);
        let guards = managed_guards(&paths, &command(&["quota", "agy"])).unwrap();
        assert!(fixture_gate(&paths, CliTool::Agy, true).is_err());
        assert!(fixture_gate(&paths, CliTool::Codex, true).is_ok());
        drop(guards);
        assert!(fixture_gate(&paths, CliTool::Agy, true).is_ok());
    }

    #[test]
    fn output_filters_raw_action_urls_at_any_depth() {
        let url = "https://accounts.google.com/appeal?hl=en&source=%2Fdesktop#next";
        let value = json!({
            "action_url": url,
            "error": [{"details": {"reason": "action_required", "action_url": "[hidden]"}},
                      {"details": {"action_url": "https://accounts.google.com/appeal?%2573tate=fixture"}},
                      {"details": {"action_url": {"value": url}}}],
            "token": {"action_url": url}
        });
        assert_eq!(
            redact_output(value),
            json!({
                "action_url": url,
                "error": [{"details": {"reason": "action_required"}}, {"details": {}}, {"details": {}}],
                "token": "[hidden]"
            })
        );
    }
    #[test]
    fn lifecycle_handoff_requires_paired_explicit_transport_marker_before_dispatch() {
        assert!(super::validate_local_handoff_policy(true, false).is_err());
        assert!(super::validate_local_handoff_policy(false, true).is_err());
        assert!(super::validate_local_handoff_policy(true, true).is_ok());
        assert!(super::validate_local_handoff_policy(false, false).is_ok());
    }
}
