mod args;
mod display;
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
use acct_protocol::{safe_agy_action_url, Envelope, ErrorInfo, ExitCode, HostInfo};
use args::{Accounts, Cli, Command, Run, Switch};
use chrono::{SecondsFormat, Utc};
use clap::{error::ErrorKind, Parser};
use serde::Serialize;
use serde_json::Value;

fn main() {
    process::exit(execute());
}

fn execute() -> i32 {
    let raw: Vec<_> = env::args_os().collect();
    let cli = match Cli::try_parse_from(&raw) {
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
    let paths = Paths::resolve(PathOverrides {
        data_dir: cli.data_dir,
        codex_home: cli.codex_home,
        config: cli.config,
    });
    if let Command::Run(run) = cli.command {
        let (provider, args) = match run {
            Run::Codex(args) => (RunProvider::Codex, args),
            Run::Agy { args, timeout_secs } => (RunProvider::Agy(timeout_secs), args),
        };
        return execute_run(
            paths,
            provider,
            args.alias.as_deref(),
            args.for_job.as_deref(),
            args.no_job_bind,
            &args.command,
        );
    }
    let paths = match paths {
        Ok(paths) => paths,
        Err(error) => return output.failure(error),
    };
    match cli.command {
        Command::Status { overview: true } => output.result(app::overview(&paths)),
        Command::Status { overview: false } => output.result(app::status(&paths)),
        Command::Doctor => output.result(Ok(app::doctor(&paths))),
        Command::Web { port } => match web::run(paths, port, cli.json) {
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
        }) => {
            let _delay = if jitter_mins > 0 {
                match acct_core::schedule::wait_for_warmup(&paths, &aliases, all, jitter_mins) {
                    Ok(lock) => Some(lock),
                    Err(error) => return output.failure(error),
                }
            } else {
                None
            };
            output.batch(app::warmup(&paths, &aliases, all, timeout_secs))
        }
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
            target,
            thread,
            turn,
            confirmation,
        }) => output.result(acct_core::codex::resume::execute(
            &paths,
            &target,
            &thread,
            &turn,
            &confirmation,
        )),
        Command::Jobs(args::Jobs::List { limit }) => output.result(app::jobs_list(&paths, limit)),
        Command::Jobs(args::Jobs::Resume {
            job_id,
            offline,
            timeout_secs,
        }) => output.result(app::jobs_resume(&paths, &job_id, offline, timeout_secs)),
        Command::Schedule(args::Schedule::Warmup(args::ScheduleWarmup::Status)) => {
            output.result(app::schedule_warmup_status(&paths))
        }
        Command::Schedule(args::Schedule::Warmup(args::ScheduleWarmup::Enable {
            interval_mins,
            jitter_mins,
            cron,
            accounts,
            all,
        })) => output.result(app::schedule_warmup_enable(
            &paths,
            WarmupScheduleRequest {
                interval_mins,
                jitter_mins,
                cron,
                accounts,
                all,
            },
        )),
        Command::Schedule(args::Schedule::Warmup(args::ScheduleWarmup::Disable)) => {
            output.result(app::schedule_warmup_disable(&paths))
        }
        Command::Wakeup(args::Wakeup::Plan {
            offline,
            timeout_secs,
        }) => output.result(app::wakeup_plan(&paths, offline, timeout_secs)),
        Command::Backup(action) => {
            use acct_core::backup;
            if matches!(action, args::Backup::List) {
                return output.result(backup::list(&paths));
            }
            output.result(
                backup::passphrase_from_stdin().and_then(|passphrase| match action {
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
                }),
            )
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
        Command::Accounts(accounts) => execute_accounts(&paths, output, accounts),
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
            output.result(app::service_agy(&paths, action.into(), lines))
        }
        Command::Service(args::Service::Codex { action }) => {
            output.result(app::service_codex(&paths, action.into()))
        }
        Command::Run(_) => unreachable!("run handled above"),
    }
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
        let target = match (alias, for_job) {
            (Some(alias), None) => RunTarget::Alias(alias),
            (None, Some(job)) => RunTarget::ForJob(job),
            _ => {
                return Err(CoreError::InvalidArgs(
                    "Specify an alias or --for-job".into(),
                ))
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
                eprintln!("acct: could not persist AGY credentials. {error}");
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

fn execute_accounts(paths: &Paths, output: Output, command: Accounts) -> i32 {
    let (provider, request) = match &command {
        Accounts::List { provider } => {
            return output.result(app::accounts_list(paths, provider.map(Into::into)));
        }
        Accounts::Login {
            provider,
            alias,
            scope,
        } => (
            *provider,
            AccountRequest::Login {
                alias,
                scope: (*scope).into(),
                json: output.json,
            },
        ),
        Accounts::SaveIfNew { provider } => {
            return output.result(app::account_save_if_new(paths, (*provider).into()));
        }
        Accounts::Save {
            provider,
            alias,
            scope,
        } => (
            *provider,
            AccountRequest::Save {
                alias,
                scope: (*scope).into(),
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
    if json && name != "run" {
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
                ))
            }
        };
        if let Some(error) = &mut error {
            error.details = error.details.take().map(redact_output);
        }
        if self.json {
            let host = HostInfo {
                hostname: redact_text(
                    &env::var("COMPUTERNAME")
                        .or_else(|_| env::var("HOSTNAME"))
                        .unwrap_or_else(|_| "unknown".into()),
                    &[],
                ),
                os: env::consts::OS.into(),
                arch: env::consts::ARCH.into(),
            };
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
}
