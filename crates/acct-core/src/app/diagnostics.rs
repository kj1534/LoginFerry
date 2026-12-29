use std::path::{Path, PathBuf};

use acct_protocol::{
    AccountEntry, AccountProvider, AccountScope, AgyStatus, CheckStatus, CodexStatus, DoctorCheck,
    DoctorCheckKind, DoctorData, HeadlessSlot, IndependentProviderEvidence, MagpieGatewayRef,
    MagpieStatus, PendingTransaction, ProcessHealth, ProviderOverviewEvidence, ProviderReadProblem,
    ReadKnowledge, RecoveryInspection, RecoverySourceKind, RecoveryState, SessionSummary,
    StateBackend, StatusData, StatusProviders,
};
use serde_json::json;

use crate::{
    agy,
    codex::{
        headless::{self, Headless},
        platform::{codex_processes, codex_version},
        quota::resolve_codex,
        service::Service,
        state_db::DesktopState,
    },
    journal::{home_string, pending_files},
    magpie::client,
    paths::Paths,
    process,
    redact::redact_text,
    vault::read_bytes,
    CoreError,
};

/// AGY conversation summaries live beside the CLI's global state.
const AGY_SUMMARIES_DB: &str = "antigravity-cli/conversation_summaries.db";
const SESSION_LIMIT: usize = 5;

pub fn status(paths: &Paths) -> Result<StatusData, CoreError> {
    status_with(
        paths,
        None,
        agy::slots::active_alias,
        native_status_observations,
    )
}

/// Resolve the current login and saved accounts together, with one native identity
/// check at most. The desktop never needs a copy of the conversation database.
pub fn overview(paths: &Paths) -> Result<StatusData, CoreError> {
    let accounts = super::accounts_list(paths, None)?.accounts;
    status_with(
        paths,
        Some(accounts),
        agy::slots::active_alias,
        native_status_observations,
    )
}

/// Opt-in partial overview for callers that understand provider-specific
/// state errors. Unlike a missing login, an unreadable AGY roster is unknown.
pub fn overview_with_provider_errors(paths: &Paths) -> Result<StatusData, CoreError> {
    let accounts = super::accounts_list(paths, Some(AccountProvider::Codex))?.accounts;
    overview_with_agy_result(
        paths,
        accounts,
        agy::list(paths),
        native_status_observations,
    )
}

fn overview_with_agy_result(
    paths: &Paths,
    mut accounts: Vec<AccountEntry>,
    agy_accounts: Result<Vec<AccountEntry>, CoreError>,
    observe: impl FnOnce(&Paths) -> Result<StatusObservations, CoreError>,
) -> Result<StatusData, CoreError> {
    let agy_error = match agy_accounts {
        Ok(rows) => {
            accounts.extend(rows);
            None
        }
        Err(error) => {
            // Only accept known provider failures and canonical enum-only
            // source diagnostics; keep unrelated preflight errors authoritative.
            let safe = match &error {
                CoreError::AgyCredentialSessionUnavailable | CoreError::CredentialInvalid(_) => {
                    acct_protocol::agy_status_error(error.code())
                }
                CoreError::PreflightBlocked { message, details }
                    if message == agy::windows::STORAGE_CONFLICT_MESSAGE =>
                {
                    acct_protocol::agy_status_error_with_details(error.code(), details.as_ref())
                        .filter(|safe| details.is_none() || safe.details.is_some())
                }
                _ => None,
            };
            Some(safe.ok_or(error)?)
        }
    };
    let mut result = status_with(paths, Some(accounts), agy::slots::active_alias, observe)?;
    result.providers.agy.error = agy_error;
    Ok(result)
}

/// Opt-in overview which never treats an unreadable provider as an empty
/// roster. In particular, an invalid explicit Codex path is not replaced by
/// the default account home. All credentials are read from disk, never by
/// starting the native provider clients.
pub fn overview_independent(paths: &Paths, codex_path_unavailable: bool) -> StatusData {
    let codex = if codex_path_unavailable {
        Err(CoreError::InvalidConfig(
            "Selected Codex home unavailable".into(),
        ))
    } else {
        (|| {
            let rows = super::accounts_list_from_disk(paths, AccountProvider::Codex)?.accounts;
            let slots = Headless::from_paths(paths)?
                .registered_slots()?
                .into_iter()
                .map(|(alias, home)| HeadlessSlot {
                    alias,
                    codex_home: home_string(&home),
                })
                .collect();
            Ok((rows, slots))
        })()
    };
    let agy = super::accounts_list_from_disk(paths, AccountProvider::Agy).map(|data| data.accounts);
    let magpie = client::Config::load_all(paths).map(|configs| {
        configs
            .iter()
            .map(|config| MagpieGatewayRef {
                url: config.gateway(),
                name: config.gateway_name(),
            })
            .collect()
    });
    let codex_process = codex_processes().map(|pids| ProcessHealth {
        name: "codex".into(),
        running: !pids.is_empty(),
        pids,
    });
    // Both AGY platform implementations return one fixed row per process
    // kind even if no process is running. Only failed enumeration is empty.
    let (agy_processes, agy_service) = agy::health_independent();
    let codex_recovery = if codex_path_unavailable {
        super::recovery_inspect::unknown(AccountProvider::Codex)
    } else {
        super::recovery_inspect::inspect(paths, AccountProvider::Codex)
    };
    let agy_recovery = super::recovery_inspect::inspect(paths, AccountProvider::Agy);

    assemble_independent(IndependentReads {
        codex,
        agy,
        magpie,
        codex_process,
        agy_processes,
        agy_service,
        codex_recovery,
        agy_recovery,
        activity: Some(crate::maintenance_cli::activity_snapshot_independent(
            paths,
            codex_path_unavailable,
        )),
        #[cfg(unix)]
        linger_enabled: agy::linux::linger_enabled(),
        #[cfg(windows)]
        linger_enabled: None,
    })
}

fn provider_problem(error: &CoreError) -> ProviderReadProblem {
    use ProviderReadProblem::*;
    match error {
        CoreError::CredentialInvalid(_) => InvalidCredential,
        CoreError::AgyCredentialSessionUnavailable => SessionUnavailable,
        CoreError::PreflightBlocked { message, .. }
            if message == agy::windows::STORAGE_CONFLICT_MESSAGE =>
        {
            StorageConflict
        }
        CoreError::PreflightBlocked { message, .. }
            if message == "Another account operation is already running" =>
        {
            Busy
        }
        CoreError::PreflightBlocked { message, .. }
            if matches!(
                message.as_str(),
                "Shared Codex home, independent accounts root and account data must not overlap"
                    | "Expected a regular file"
                    | "Cannot establish native profile lock scope"
                    | "Native operation owner is not a directory"
                    | "Native operation owner is not a direct directory"
                    | "Native resource lock location is not a directory"
                    | "Native resource path must be valid UTF-8"
            ) =>
        {
            InvalidPathOrConfig
        }
        CoreError::RecoveryRequired(_) => RecoveryPending,
        CoreError::InvalidArgs(_) | CoreError::InvalidConfig(_) => InvalidPathOrConfig,
        CoreError::Io(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            PermissionDenied
        }
        _ => ReadUnavailable,
    }
}

struct IndependentReads {
    codex: Result<(Vec<AccountEntry>, Vec<HeadlessSlot>), CoreError>,
    agy: Result<Vec<AccountEntry>, CoreError>,
    magpie: Result<Vec<MagpieGatewayRef>, CoreError>,
    codex_process: Result<ProcessHealth, CoreError>,
    agy_processes: Vec<ProcessHealth>,
    agy_service: Option<acct_protocol::ServiceHealth>,
    codex_recovery: RecoveryInspection,
    agy_recovery: RecoveryInspection,
    activity: Option<acct_protocol::maintenance_cli::CliActivitySnapshot>,
    linger_enabled: Option<bool>,
}

fn knowledge(problem: Option<ProviderReadProblem>) -> ReadKnowledge {
    if problem.is_some() {
        ReadKnowledge::Unknown
    } else {
        ReadKnowledge::Known
    }
}

// Enforce the same roster identity/shape constraints used by the typed
// transport before combining providers. A corrupt duplicate or ambiguous
// active selection affects this provider only, not the healthy peer.
fn valid_roster(provider: AccountProvider, rows: &[AccountEntry]) -> bool {
    use std::collections::BTreeSet;
    let mut seen = BTreeSet::new();
    let mut active = BTreeSet::new();
    let insensitive = provider == AccountProvider::Agy || cfg!(windows);
    rows.iter().all(|row| {
        let scope = match (provider, row.scope) {
            (AccountProvider::Agy, None) => 0,
            (AccountProvider::Codex, Some(AccountScope::Desktop)) => 1,
            (AccountProvider::Codex, Some(AccountScope::Headless))
                if row.codex_home.as_deref().is_some_and(|home| {
                    !home.trim().is_empty() && !home.chars().any(char::is_control)
                }) =>
            {
                2
            }
            _ => return false,
        };
        row.provider == provider
            && !row.alias.trim().is_empty()
            && row.alias.len() <= 256
            && row.alias.trim() == row.alias
            && !row.alias.chars().any(char::is_control)
            && seen.insert((
                scope,
                if insensitive {
                    row.alias.to_ascii_lowercase()
                } else {
                    row.alias.clone()
                },
            ))
            && (!row.active || active.insert(scope))
    })
}

fn valid_slots(rows: &[AccountEntry], slots: &[HeadlessSlot]) -> bool {
    slots.iter().enumerate().all(|(index, slot)| {
        !slot.alias.trim().is_empty()
            && slot.alias.len() <= 256
            && slot.alias.trim() == slot.alias
            && !slot.alias.chars().any(char::is_control)
            && !slot.codex_home.trim().is_empty()
            && !slot.codex_home.chars().any(char::is_control)
            && slots[..index]
                .iter()
                .all(|prior| !headless::same_alias(&prior.alias, &slot.alias))
    }) && rows
        .iter()
        .filter(|row| row.scope == Some(AccountScope::Headless))
        .all(|row| {
            slots.iter().any(|slot| {
                headless::same_alias(&row.alias, &slot.alias)
                    && row.codex_home.as_deref() == Some(slot.codex_home.as_str())
            })
        })
}

fn assemble_independent(reads: IndependentReads) -> StatusData {
    let mut accounts = Vec::new();
    let mut processes = Vec::new();
    let current = |rows: &[AccountEntry], provider, scope| {
        rows.iter()
            .find(|row| row.active && row.provider == provider && row.scope == scope)
            .map(|row| row.alias.clone())
    };
    let (codex, codex_problem) = match reads.codex {
        Ok((rows, slots))
            if valid_roster(AccountProvider::Codex, &rows) && valid_slots(&rows, &slots) =>
        {
            let active = current(&rows, AccountProvider::Codex, Some(AccountScope::Desktop));
            accounts.extend(rows);
            (
                CodexStatus {
                    active,
                    headless_slots: slots,
                },
                None,
            )
        }
        Ok(_) => (
            CodexStatus::default(),
            Some(ProviderReadProblem::InvalidPathOrConfig),
        ),
        Err(error) => (CodexStatus::default(), Some(provider_problem(&error))),
    };
    let (agy_active, agy_error, agy_problem) = match reads.agy.and_then(|rows| {
        if valid_roster(AccountProvider::Agy, &rows) {
            Ok(rows)
        } else {
            Err(CoreError::InvalidConfig(
                "Invalid AGY roster identity metadata".into(),
            ))
        }
    }) {
        Ok(rows) => {
            let active = current(&rows, AccountProvider::Agy, None);
            accounts.extend(rows);
            (active, None, None)
        }
        Err(error) => {
            let problem = provider_problem(&error);
            let safe = match &error {
                CoreError::PreflightBlocked { details, .. }
                    if problem == ProviderReadProblem::StorageConflict =>
                {
                    acct_protocol::agy_status_error_with_details(error.code(), details.as_ref())
                }
                CoreError::AgyCredentialSessionUnavailable | CoreError::CredentialInvalid(_) => {
                    acct_protocol::agy_status_error(error.code())
                }
                _ => None,
            }
            .unwrap_or_else(|| {
                acct_protocol::provider_read_problem_error(AccountProvider::Agy, problem)
            });
            (None, Some(safe), Some(problem))
        }
    };
    let (magpie, magpie_knowledge) = match reads.magpie {
        Ok(gateways) => (MagpieStatus {
            configured: Some(!gateways.is_empty()),
            gateway: gateways.first().map(|gateway| gateway.url.clone()),
            gateways,
            error: None,
        }, ReadKnowledge::Known),
        Err(error) => (MagpieStatus {
            error: Some(acct_protocol::ErrorInfo {
                code: error.code().into(),
                message: "Magpie configuration could not be read; check its configured sources and permissions".into(),
                details: None,
            }),
            ..MagpieStatus::default()
        }, ReadKnowledge::Unknown),
    };
    let codex_process_problem = match reads.codex_process {
        Ok(row) => {
            processes.push(row);
            None
        }
        Err(error) => Some(provider_problem(&error)),
    };
    let agy_process_problem = if reads.agy_processes.is_empty() {
        Some(ProviderReadProblem::ReadUnavailable)
    } else {
        processes.extend(reads.agy_processes);
        None
    };
    let pending_transactions = [&reads.codex_recovery, &reads.agy_recovery]
        .into_iter()
        .filter(|inspection| {
            inspection.sources.iter().any(|source| {
                source.kind == RecoverySourceKind::TransactionJournal
                    && source.state == RecoveryState::Pending
            })
        })
        .map(|inspection| PendingTransaction {
            provider: inspection.provider,
            id: match inspection.provider {
                AccountProvider::Codex => "codex-transaction-journal".into(),
                AccountProvider::Agy => agy::TX_FILE.into(),
            },
            stage: "pending".into(),
        })
        .collect();
    let recovery_required = reads.codex_recovery.shared_state() != RecoveryState::Clear
        || reads.agy_recovery.shared_state() != RecoveryState::Clear;
    StatusData {
        accounts: Some(accounts),
        cli_version: Some(env!("CARGO_PKG_VERSION").into()),
        providers: StatusProviders {
            codex,
            agy: AgyStatus {
                active: agy_active,
                error: agy_error,
                linger_enabled: reads.linger_enabled,
            },
            magpie,
        },
        independent_providers: Some(IndependentProviderEvidence {
            version: 1,
            codex: ProviderOverviewEvidence {
                roster: knowledge(codex_problem),
                roster_problem: codex_problem,
                processes: knowledge(codex_process_problem),
                process_problem: codex_process_problem,
                recovery: reads.codex_recovery,
            },
            agy: ProviderOverviewEvidence {
                roster: knowledge(agy_problem),
                roster_problem: agy_problem,
                processes: knowledge(agy_process_problem),
                process_problem: agy_process_problem,
                recovery: reads.agy_recovery,
            },
            magpie: magpie_knowledge,
        }),
        recovery_required,
        pending_transactions,
        services: reads.agy_service.into_iter().collect(),
        processes,
        activity: reads.activity,
        active_sessions: Vec::new(),
    }
}

// Legacy status remains fail-closed when native process identity cannot be
// inspected. Disk/status assembly tests supply explicit local observations
// rather than depend on another Windows user's desktop or a real login.
struct StatusObservations {
    processes: Vec<ProcessHealth>,
    agy_service: Option<acct_protocol::ServiceHealth>,
    activity: Option<acct_protocol::maintenance_cli::CliActivitySnapshot>,
    linger_enabled: Option<bool>,
}

fn native_status_observations(paths: &Paths) -> Result<StatusObservations, CoreError> {
    let pids = codex_processes()?;
    let mut processes = vec![ProcessHealth {
        name: "codex".into(),
        running: !pids.is_empty(),
        pids,
    }];
    let (agy_processes, agy_service) = agy::health();
    processes.extend(agy_processes);
    Ok(StatusObservations {
        processes,
        agy_service,
        activity: Some(crate::maintenance_cli::activity_snapshot(paths)),
        #[cfg(unix)]
        linger_enabled: agy::linux::linger_enabled(),
        #[cfg(windows)]
        linger_enabled: None,
    })
}

#[cfg(test)]
fn fixture_status_observations(_: &Paths) -> Result<StatusObservations, CoreError> {
    Ok(StatusObservations {
        processes: vec![ProcessHealth {
            name: "codex".into(),
            running: true,
            pids: vec![11, 22],
        }],
        agy_service: None,
        activity: None,
        linger_enabled: None,
    })
}

#[cfg(test)]
pub(crate) fn status_fixture(paths: &Paths) -> Result<StatusData, CoreError> {
    // In particular a redirected synthetic home does not redirect WCM.
    status_with(paths, None, |_| Ok(None), fixture_status_observations)
}

fn status_with(
    paths: &Paths,
    accounts: Option<Vec<AccountEntry>>,
    agy_active_alias: impl FnOnce(&Paths) -> Result<Option<String>, CoreError>,
    observe: impl FnOnce(&Paths) -> Result<StatusObservations, CoreError>,
) -> Result<StatusData, CoreError> {
    let (active, agy_active) = if let Some(entries) = &accounts {
        let current = |provider, scope| {
            entries
                .iter()
                .find(|row| row.active && row.provider == provider && row.scope == scope)
                .map(|row| row.alias.clone())
        };
        (
            current(AccountProvider::Codex, Some(AccountScope::Desktop)),
            current(AccountProvider::Agy, None),
        )
    } else {
        (
            Service::from_paths(paths)?
                .active_account()?
                .map(|entry| entry.alias),
            agy_active_alias(paths)?,
        )
    };
    let headless_slots = Headless::from_paths(paths)?
        .registered_slots()?
        .into_iter()
        .map(|(alias, home)| HeadlessSlot {
            alias,
            codex_home: home_string(&home),
        })
        .collect();
    let pending_transactions = pending_transactions(paths)?;
    let magpie = match client::Config::load_all(paths) {
        Ok(configs) => {
            let gateways: Vec<_> = configs
                .iter()
                .map(|config| MagpieGatewayRef {
                    url: config.gateway(),
                    name: config.gateway_name(),
                })
                .collect();
            MagpieStatus {
                configured: Some(!gateways.is_empty()),
                gateway: gateways.first().map(|gateway| gateway.url.clone()),
                gateways,
                error: None,
            }
        }
        Err(error) => MagpieStatus {
            configured: Some(false),
            error: Some(error.error_info()),
            ..MagpieStatus::default()
        },
    };
    let StatusObservations {
        processes,
        agy_service,
        activity,
        linger_enabled,
    } = observe(paths)?;
    let active_sessions = if accounts.is_some() {
        Vec::new()
    } else {
        active_sessions(paths)
    };
    Ok(StatusData {
        accounts,
        cli_version: Some(env!("CARGO_PKG_VERSION").into()),
        providers: StatusProviders {
            codex: CodexStatus {
                active,
                headless_slots,
            },
            agy: AgyStatus {
                active: agy_active,
                error: None,
                linger_enabled,
            },
            magpie,
        },
        independent_providers: None,
        recovery_required: !pending_transactions.is_empty(),
        pending_transactions,
        services: agy_service.into_iter().collect(),
        processes,
        activity,
        active_sessions,
    })
}

/// Recent AGY conversations plus bound jobs, best-effort: `acct status` must stay fast
/// and keep working when the summaries database is absent, locked, or schema-shifted.
fn active_sessions(paths: &Paths) -> Vec<SessionSummary> {
    let mut sessions = agy_conversations(&paths.gemini_dir().join(AGY_SUMMARIES_DB));
    sessions.extend(bound_sessions(&paths.data_dir));
    sessions
}

fn agy_conversations(path: &Path) -> Vec<SessionSummary> {
    read_conversations(path).unwrap_or_default()
}

fn read_conversations(path: &Path) -> Option<Vec<SessionSummary>> {
    // AGY's summaries database is read through the shared snapshot reader so `acct status`
    // never creates or rewrites a file beside it.
    let (_snapshot, db) = crate::sqlite_readonly::open_consistent_readonly_snapshot(path)?;
    let mut schema = db
        .prepare("PRAGMA table_info(conversation_summaries)")
        .ok()?;
    let columns = schema
        .query_map([], |row| row.get::<_, String>(1))
        .ok()?
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    for required in [
        "conversation_id",
        "workspace_uris",
        "status",
        "not_fully_idle",
        "last_modified_time",
    ] {
        if !columns.iter().any(|column| column == required) {
            return None;
        }
    }
    let title = match (
        columns.iter().any(|column| column == "title"),
        columns.iter().any(|column| column == "summary"),
    ) {
        (true, true) => "COALESCE(NULLIF(title, ''), NULLIF(summary, ''))",
        (true, false) => "NULLIF(title, '')",
        (false, true) => "NULLIF(summary, '')",
        (false, false) => "NULL",
    };
    let mut query = db
        .prepare(&format!(
            "SELECT conversation_id, workspace_uris, {title},
                    COALESCE(not_fully_idle != 0, 0)
                    OR COALESCE(status, '') NOT IN ('', 'CASCADE_RUN_STATUS_IDLE')
             FROM conversation_summaries ORDER BY last_modified_time DESC",
        ))
        .ok()?;
    let rows = query
        .query_map([], |row| {
            Ok((
                row.get::<_, Option<String>>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, bool>(3)?,
            ))
        })
        .ok()?
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let mut sessions: Vec<_> = rows
        .into_iter()
        .filter_map(|(id, workspace, title, busy)| {
            let id = id.filter(|id| !id.is_empty())?;
            let cwd = workspace.as_deref().and_then(workspace_cwd);
            // `agy --conversation` only reopens a conversation it can still place, so the
            // command needs a quotable ID and the workspace the conversation belongs to.
            let resume_command = cwd
                .as_ref()
                .filter(|_| headless::is_safe_session_id(&id))
                .map(|_| format!("agy --conversation {id}"));
            Some(SessionSummary {
                provider: AccountProvider::Agy,
                pid: None,
                cwd,
                resume_command,
                conversation_id: Some(id),
                title: title
                    .as_deref()
                    .map(|title| redact_text(title, &[]).chars().take(240).collect()),
                job_id: None,
                alias: None,
                restart_hint: None,
                interrupted: busy,
            })
        })
        .collect();
    // Busy conversations first, otherwise the most recently modified ones.
    if sessions.iter().any(|session| session.interrupted) {
        sessions.retain(|session| session.interrupted);
    }
    sessions.truncate(SESSION_LIMIT);
    Some(sessions)
}

/// First `file://` workspace URI of a conversation, as a display path.
fn workspace_cwd(uris: &str) -> Option<String> {
    let uris: Vec<String> = serde_json::from_str(uris).ok()?;
    let uri = uris
        .iter()
        .map(String::as_str)
        .find(|uri| uri.starts_with("file://"))?;
    let rest = uri.strip_prefix("file://")?;
    let path = rest
        .strip_prefix("localhost")
        .unwrap_or(rest)
        .split(['?', '#'])
        .next()?;
    let path = match path.strip_prefix('/') {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => rest,
        _ => path,
    };
    (!path.is_empty()).then(|| path.to_owned())
}

fn bound_sessions(data_dir: &Path) -> Vec<SessionSummary> {
    let Ok(jobs) = headless::load_jobs(data_dir) else {
        return Vec::new();
    };
    headless::sorted_bindings(jobs)
        .into_iter()
        .take(SESSION_LIMIT)
        .map(|binding| SessionSummary {
            provider: binding.provider,
            pid: None,
            cwd: (!binding.home_dir.is_empty()).then(|| binding.home_dir.clone()),
            conversation_id: None,
            title: None,
            job_id: Some(binding.job_id.clone()),
            alias: Some(binding.alias.clone()),
            resume_command: headless::resume_command(&binding),
            restart_hint: headless::restart_hint(&binding, None),
            interrupted: false,
        })
        .collect()
}

fn pending_transactions(paths: &Paths) -> Result<Vec<PendingTransaction>, CoreError> {
    let mut pending: Vec<_> = pending_files(&paths.data_dir)?
        .into_iter()
        .map(|name| PendingTransaction {
            provider: AccountProvider::Codex,
            id: name.into(),
            stage: "pending".into(),
        })
        .collect();
    if let Some((stage, _)) = agy::read_tx_summary(&paths.data_dir)? {
        pending.push(PendingTransaction {
            provider: AccountProvider::Agy,
            id: agy::TX_FILE.into(),
            stage,
        });
    }
    Ok(pending)
}

pub fn doctor(paths: &Paths) -> DoctorData {
    use DoctorCheckKind::*;

    let mut checks = Vec::new();
    let mut push = |check, result| checks.push(doctor_check(check, result));
    let codex = resolve_codex(None);
    let agy = agy::quota::resolve_binary(None);
    let (codex_version, agy_version) = std::thread::scope(|scope| {
        let codex_version = scope.spawn(|| {
            codex
                .as_ref()
                .ok()
                .map(|path| codex_version(path))
                .transpose()
        });
        let agy_version = agy
            .as_ref()
            .ok()
            .map(|path| agy::quota::version(path, 5))
            .transpose();
        (
            codex_version.join().expect("Codex version worker"),
            agy_version,
        )
    });
    push(CodexBinary, binary_check(&codex, "Codex", "codex", None));
    push(
        CodexVersion,
        codex_version.map_err(|error| error.to_string()),
    );
    #[cfg(windows)]
    let agy_install = std::env::var_os("LOCALAPPDATA")
        .filter(|root| !root.is_empty())
        .map(|root| PathBuf::from(root).join("agy/bin/agy.exe"));
    #[cfg(not(windows))]
    let agy_install: Option<PathBuf> = None;
    push(
        AgyBinary,
        binary_check(&agy, "AGY", "agy", agy_install.as_deref()),
    );
    push(AgyVersion, agy_version.map_err(|error| error.to_string()));
    match headless_checks(paths) {
        Ok(headless) => checks.extend(headless),
        Err(error) => checks.push(doctor_check(HeadlessCodexConfig, Err(error.to_string()))),
    }
    checks.push(doctor_check(
        DesktopSqliteSchema,
        DesktopState::new(&paths.codex_desktop_home, StateBackend::Sqlite)
            .inspect_schema()
            .map(|exists| exists.then(|| "Desktop SQLite schema version 1 is valid".into()))
            .map_err(|error| error.to_string()),
    ));
    checks.push(doctor_check(
        PiMagpieConfig,
        crate::magpie::overlay::read(paths)
            .and_then(|_| client::Config::load_all(paths))
            .map(|configs| {
                configs
                    .first()
                    .map(|config| format!("Magpie gateway configured at {}", config.gateway()))
            })
            .map_err(|error| error.to_string()),
    ));
    let legacy: Vec<_> = [
        "aswap",
        "CodexSwitcher",
        "AGYAccountManager",
        "antigravity-tools",
    ]
    .into_iter()
    .filter(|name| process::find_program(std::path::Path::new(name)).is_some())
    .collect();
    checks.push(doctor_check(
        LegacyConflicts,
        if legacy.is_empty() {
            Ok(Some(
                "No legacy account switcher executables found on PATH".into(),
            ))
        } else {
            Err(format!(
                "Legacy account switcher executables on PATH: {}",
                legacy.join(", ")
            ))
        },
    ));
    checks.push(doctor_check(
        PendingTransactions,
        match pending_transactions(paths) {
            Ok(pending) if pending.is_empty() => Ok(Some("No pending switch transactions".into())),
            Ok(pending) => Err(format!(
                "Recovery required for {}",
                pending
                    .into_iter()
                    .map(|tx| tx.id)
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
            Err(error) => Err(error.to_string()),
        },
    ));
    DoctorData { checks }
}

fn binary_check(
    resolved: &Result<PathBuf, CoreError>,
    label: &str,
    program: &str,
    install_path: Option<&Path>,
) -> Result<Option<String>, String> {
    if resolved.is_ok() {
        return Ok(Some(format!("{label} executable found")));
    }
    if process::find_unusable_program(Path::new(program)).is_some()
        || install_path.is_some_and(process::unusable_executable)
    {
        return Err(format!(
            "{label} executable exists but is inaccessible or not executable"
        ));
    }
    Ok(None)
}

fn doctor_check(check: DoctorCheckKind, result: Result<Option<String>, String>) -> DoctorCheck {
    let (status, message) = match result {
        Ok(Some(message)) => (CheckStatus::Pass, message),
        Err(message) => (CheckStatus::Fail, message),
        Ok(None) => (
            CheckStatus::Skipped,
            match check {
                DoctorCheckKind::DesktopSqliteSchema => "Desktop database is absent",
                DoctorCheckKind::HeadlessCodexConfig => "No headless slots found",
                DoctorCheckKind::CodexBinary | DoctorCheckKind::CodexVersion => {
                    "Codex is not installed"
                }
                DoctorCheckKind::AgyBinary | DoctorCheckKind::AgyVersion => "AGY is not installed",
                DoctorCheckKind::PiMagpieConfig => "Magpie is not configured",
                _ => "Executable is unavailable",
            }
            .into(),
        ),
    };
    DoctorCheck {
        check,
        status,
        message: redact_text(&message, &[]),
        details: None,
    }
}

fn headless_checks(paths: &Paths) -> Result<Vec<DoctorCheck>, CoreError> {
    let slots = Headless::from_paths(paths)?.slot_dirs()?;
    let kind = DoctorCheckKind::HeadlessCodexConfig;
    if slots.is_empty() {
        return Ok(vec![doctor_check(kind, Ok(None))]);
    }
    Ok(slots
        .into_iter()
        .map(|(alias, home)| {
            let valid = read_bytes(&home.join("config.toml"), true)
                .ok()
                .flatten()
                .and_then(|raw| toml::from_str::<toml::Table>(std::str::from_utf8(&raw).ok()?).ok())
                .is_some_and(|config| {
                    config
                        .get("cli_auth_credentials_store")
                        .and_then(toml::Value::as_str)
                        == Some("file")
                });
            let mut check = doctor_check(
                kind,
                if valid {
                    Ok(Some(format!("{alias} uses file credential storage")))
                } else {
                    Err(format!(
                        "{alias} needs cli_auth_credentials_store = \"file\" in config.toml"
                    ))
                },
            );
            check.details = Some(json!({ "alias": redact_text(&alias, &[]) }));
            check
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs, process::Command};

    fn independent_fixture() -> IndependentReads {
        use acct_protocol::{RecoveryAdvice, RecoveryReason, RecoveryScope, RecoverySource};
        let row = |provider, scope, alias: &str| AccountEntry {
            provider,
            alias: alias.into(),
            quota_identity: None,
            reauth_identity: None,
            reauth_pending: None,
            login_save_state: None,
            login_save_binding: None,
            scope,
            codex_home: None,
            email: None,
            active: true,
            auth_method: None,
            project_id: None,
            project_name: None,
            location: None,
            user_tier: None,
        };
        let recovery = |provider| {
            let mut kinds = vec![
                (
                    RecoveryScope::Shared,
                    RecoverySourceKind::TransactionJournal,
                ),
                (RecoveryScope::Shared, RecoverySourceKind::NativeFence),
            ];
            if provider == AccountProvider::Agy {
                kinds.extend([
                    (RecoveryScope::Isolated, RecoverySourceKind::IsolatedRun),
                    (RecoveryScope::Isolated, RecoverySourceKind::IsolatedHandoff),
                ]);
            }
            RecoveryInspection {
                provider,
                review_binding: None,
                sources: kinds
                    .into_iter()
                    .map(|(scope, kind)| RecoverySource {
                        scope,
                        kind,
                        state: RecoveryState::Clear,
                        reason: RecoveryReason::Absent,
                        advice: RecoveryAdvice::None,
                        marker_count: Some(0),
                    })
                    .collect(),
            }
        };
        IndependentReads {
            codex: Ok((
                vec![row(
                    AccountProvider::Codex,
                    Some(AccountScope::Desktop),
                    "fixture-codex",
                )],
                vec![HeadlessSlot {
                    alias: "fixture-slot".into(),
                    codex_home: "/fixture/slot".into(),
                }],
            )),
            agy: Ok(vec![row(AccountProvider::Agy, None, "fixture-agy")]),
            magpie: Ok(vec![MagpieGatewayRef {
                url: "https://example.test/v1".into(),
                name: None,
            }]),
            codex_process: Ok(ProcessHealth {
                name: "codex".into(),
                running: false,
                pids: vec![],
            }),
            agy_processes: vec![
                ProcessHealth {
                    name: "agy".into(),
                    running: true,
                    pids: vec![111],
                },
                ProcessHealth {
                    name: "antigravity-cli-daemon.service".into(),
                    running: false,
                    pids: vec![],
                },
            ],
            agy_service: None,
            codex_recovery: recovery(AccountProvider::Codex),
            agy_recovery: recovery(AccountProvider::Agy),
            activity: None,
            linger_enabled: None,
        }
    }

    #[test]
    fn independent_overview_keeps_each_healthy_provider_when_other_roster_fails() {
        let mut fixture = independent_fixture();
        fixture.codex = Err(CoreError::CredentialInvalid(
            "synthetic-private-codex".into(),
        ));
        let status = assemble_independent(fixture);
        assert!(acct_protocol::valid_independent_overview(&status));
        let evidence = status.independent_providers.as_ref().unwrap();
        assert_eq!(evidence.codex.roster, ReadKnowledge::Unknown);
        assert_eq!(
            evidence.codex.roster_problem,
            Some(ProviderReadProblem::InvalidCredential)
        );
        assert_eq!(evidence.agy.roster, ReadKnowledge::Known);
        assert_eq!(status.accounts.as_ref().unwrap().len(), 1);
        assert_eq!(status.providers.agy.active.as_deref(), Some("fixture-agy"));
        assert!(status.providers.codex.active.is_none());
        assert!(status.providers.codex.headless_slots.is_empty());
        assert_eq!(status.providers.magpie.configured, Some(true));
        assert_eq!(status.processes.len(), 3);
        assert!(!serde_json::to_string(&status)
            .unwrap()
            .contains("synthetic-private"));

        let mut fixture = independent_fixture();
        fixture.agy = Err(CoreError::PreflightBlocked {
            message: agy::windows::STORAGE_CONFLICT_MESSAGE.into(),
            details: Some(json!({
                "agy_conflicts":[{"left":"unified_cli","right":"unified_desktop","reasons":["subject_mismatch"]}],
                "synthetic-private": "not passed through"
            })),
        });
        let status = assemble_independent(fixture);
        assert!(acct_protocol::valid_independent_overview(&status));
        let evidence = status.independent_providers.as_ref().unwrap();
        assert_eq!(evidence.codex.roster, ReadKnowledge::Known);
        assert_eq!(evidence.agy.roster, ReadKnowledge::Unknown);
        assert_eq!(
            evidence.agy.roster_problem,
            Some(ProviderReadProblem::StorageConflict)
        );
        assert_eq!(
            status.providers.codex.active.as_deref(),
            Some("fixture-codex")
        );
        assert_eq!(status.providers.codex.headless_slots.len(), 1);
        assert!(status.providers.agy.active.is_none());
        assert_eq!(status.accounts.as_ref().unwrap().len(), 1);
        let error = status.providers.agy.error.as_ref().unwrap();
        assert_eq!(error.code, acct_protocol::error_codes::PREFLIGHT_BLOCKED);
        assert_eq!(
            error.details.as_ref().unwrap()["agy_conflicts"][0]["reasons"][0],
            "subject_mismatch"
        );
        assert!(!serde_json::to_string(&status)
            .unwrap()
            .contains("synthetic-private"));
    }

    #[test]
    fn independent_overview_ambiguous_rosters_fail_only_the_affected_provider() {
        let mut fixture = independent_fixture();
        let (rows, _) = fixture.codex.as_mut().unwrap();
        let mut duplicate = rows[0].clone();
        duplicate.alias = "second-active".into();
        rows.push(duplicate);
        let status = assemble_independent(fixture);
        assert!(acct_protocol::valid_independent_overview(&status));
        assert_eq!(
            status.independent_providers.as_ref().unwrap().codex.roster,
            ReadKnowledge::Unknown
        );
        assert_eq!(status.providers.agy.active.as_deref(), Some("fixture-agy"));
        assert!(status.providers.codex.active.is_none());
        assert!(status.providers.codex.headless_slots.is_empty());
        assert_eq!(status.accounts.as_ref().unwrap().len(), 1);

        let mut fixture = independent_fixture();
        let rows = fixture.agy.as_mut().unwrap();
        let mut duplicate = rows[0].clone();
        duplicate.alias = duplicate.alias.to_ascii_uppercase();
        duplicate.active = false;
        rows.push(duplicate);
        let status = assemble_independent(fixture);
        assert!(acct_protocol::valid_independent_overview(&status));
        assert_eq!(
            status.independent_providers.as_ref().unwrap().agy.roster,
            ReadKnowledge::Unknown
        );
        assert_eq!(
            status.providers.codex.active.as_deref(),
            Some("fixture-codex")
        );
        assert!(status.providers.agy.active.is_none());
        assert!(status.providers.agy.error.is_some());
        assert_eq!(status.accounts.as_ref().unwrap().len(), 1);

        let mut fixture = independent_fixture();
        let (rows, _) = fixture.codex.as_mut().unwrap();
        let mut headless = rows[0].clone();
        headless.alias = "missing-slot".into();
        headless.scope = Some(AccountScope::Headless);
        headless.codex_home = Some("/fixture/missing".into());
        rows.push(headless);
        let status = assemble_independent(fixture);
        assert!(acct_protocol::valid_independent_overview(&status));
        assert_eq!(
            status.independent_providers.as_ref().unwrap().codex.roster,
            ReadKnowledge::Unknown
        );
        assert_eq!(status.providers.agy.active.as_deref(), Some("fixture-agy"));
    }

    #[test]
    fn independent_overview_failed_process_and_magpie_reads_are_unknown_not_idle() {
        let mut fixture = independent_fixture();
        fixture.codex_process = Err(CoreError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "synthetic-private-process",
        )));
        fixture.magpie = Err(CoreError::InvalidConfig("synthetic-private-magpie".into()));
        let status = assemble_independent(fixture);
        assert!(acct_protocol::valid_independent_overview(&status));
        let evidence = status.independent_providers.as_ref().unwrap();
        assert_eq!(evidence.codex.processes, ReadKnowledge::Unknown);
        assert_eq!(
            evidence.codex.process_problem,
            Some(ProviderReadProblem::PermissionDenied)
        );
        assert_eq!(evidence.agy.processes, ReadKnowledge::Known);
        assert_eq!(evidence.magpie, ReadKnowledge::Unknown);
        assert!(status.providers.magpie.configured.is_none());
        assert!(status.providers.magpie.gateway.is_none());
        assert!(status.providers.magpie.gateways.is_empty());
        assert!(status.providers.magpie.error.is_some());
        assert_eq!(status.processes.len(), 2);
        assert_eq!(status.processes[0].name, "agy");
        assert!(status.processes[0].running);
        assert_eq!(status.processes[1].name, "antigravity-cli-daemon.service");
        assert!(!status.processes[1].running);
        assert_eq!(status.accounts.as_ref().unwrap().len(), 2);
        assert!(!serde_json::to_string(&status)
            .unwrap()
            .contains("synthetic-private"));

        let mut fixture = independent_fixture();
        fixture.agy_processes.clear();
        fixture.agy = Ok(Vec::new());
        let status = assemble_independent(fixture);
        assert!(acct_protocol::valid_independent_overview(&status));
        let evidence = status.independent_providers.as_ref().unwrap();
        assert_eq!(evidence.agy.processes, ReadKnowledge::Unknown);
        assert_eq!(
            evidence.agy.process_problem,
            Some(ProviderReadProblem::ReadUnavailable)
        );
        assert_eq!(evidence.agy.roster, ReadKnowledge::Known); // actual empty roster
        assert!(status.providers.agy.error.is_none());
        assert_eq!(status.processes.len(), 1);
        assert_eq!(status.processes[0].name, "codex");
        assert!(!status.processes[0].running); // genuine observed idle
    }

    #[test]
    fn independent_overview_recovery_projection_is_metadata_only() {
        use acct_protocol::{RecoveryAdvice, RecoveryReason};
        let mut fixture = independent_fixture();
        let journal = &mut fixture.codex_recovery.sources[0];
        journal.state = RecoveryState::Pending;
        journal.reason = RecoveryReason::MarkerPresent;
        journal.advice = RecoveryAdvice::ReviewTransaction;
        journal.marker_count = Some(1);
        let fence = &mut fixture.codex_recovery.sources[1];
        fence.state = RecoveryState::Pending;
        fence.reason = RecoveryReason::OwnedFence;
        fence.advice = RecoveryAdvice::ReviewTransaction;
        fence.marker_count = Some(1);
        // AGY isolated pending doesn't imply shared recovery is pending.
        let isolated = &mut fixture.agy_recovery.sources[2];
        isolated.state = RecoveryState::Pending;
        isolated.reason = RecoveryReason::MarkerPresent;
        isolated.advice = RecoveryAdvice::RecoverStoppedRun;
        isolated.marker_count = Some(1);
        let status = assemble_independent(fixture);
        assert!(acct_protocol::valid_independent_overview(&status));
        assert!(status.recovery_required);
        assert_eq!(status.pending_transactions.len(), 1);
        assert_eq!(
            status.pending_transactions[0].provider,
            AccountProvider::Codex
        );
        assert_eq!(status.pending_transactions[0].stage, "pending");
        let evidence = status.independent_providers.as_ref().unwrap();
        assert_eq!(evidence.agy.recovery.shared_state(), RecoveryState::Clear);

        let mut fixture = independent_fixture();
        fixture.codex_recovery = super::super::recovery_inspect::unknown(AccountProvider::Codex);
        let status = assemble_independent(fixture);
        assert!(acct_protocol::valid_independent_overview(&status));
        assert!(status.recovery_required);
        assert!(status.pending_transactions.is_empty());
    }

    #[test]
    fn doctor_skips_missing_tools_and_flags_pending_or_invalid_configuration() {
        use DoctorCheckKind::*;
        const FIXTURE: &str = "ACCT_DOCTOR_TEST_FIXTURE";
        let Some(root) = env::var_os(FIXTURE).map(std::path::PathBuf::from) else {
            // Isolate executable discovery without changing PATH for other tests.
            let dir = tempfile::TempDir::new_in(env::temp_dir().canonicalize().unwrap()).unwrap();
            let output = Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "app::diagnostics::tests::doctor_skips_missing_tools_and_flags_pending_or_invalid_configuration",
                ])
                .env(FIXTURE, dir.path())
                .env("PATH", dir.path())
                .env("LOCALAPPDATA", dir.path())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        };

        let paths = Paths::from_dirs(root.clone(), root.join("data"), None, None);
        fs::create_dir(&paths.data_dir).unwrap();
        let check = |report: &DoctorData, kind| {
            let check = report
                .checks
                .iter()
                .find(|check| check.check == kind)
                .unwrap();
            (check.status, check.message.clone())
        };
        let report = doctor(&paths);
        for (kind, message) in [
            (CodexBinary, "Codex is not installed"),
            (CodexVersion, "Codex is not installed"),
            (AgyBinary, "AGY is not installed"),
            (AgyVersion, "AGY is not installed"),
            (PiMagpieConfig, "Magpie is not configured"),
        ] {
            assert_eq!(check(&report, kind), (CheckStatus::Skipped, message.into()));
        }
        assert_eq!(check(&report, PendingTransactions).0, CheckStatus::Pass);

        #[cfg(unix)]
        {
            fs::write(root.join("codex"), "non-executable fixture").unwrap();
            fs::write(root.join("agy"), "non-executable fixture").unwrap();
        }
        #[cfg(windows)]
        {
            fs::create_dir(root.join("codex.exe")).unwrap();
            fs::create_dir_all(root.join("agy/bin/agy.exe")).unwrap();
        }
        let report = doctor(&paths);
        for kind in [CodexBinary, AgyBinary] {
            assert_eq!(check(&report, kind).0, CheckStatus::Fail);
        }

        fs::write(paths.data_dir.join("pending.json"), "fixture marker").unwrap();
        let file = paths.data_dir.join("magpie-gateways.toml");
        fs::write(&file, "[[gateways]]\nurl = \"https://example.com/v1\"").unwrap();
        assert_eq!(check(&doctor(&paths), PiMagpieConfig).0, CheckStatus::Pass);
        for invalid in [
            "[[gateways]",
            "[[gateways]]\nurl = \"http://example.com/v1\"",
        ] {
            fs::write(&file, invalid).unwrap();
            let report = doctor(&paths);
            assert_eq!(check(&report, PiMagpieConfig).0, CheckStatus::Fail);
            let (status, message) = check(&report, PendingTransactions);
            assert_eq!(status, CheckStatus::Fail);
            assert!(message.contains("pending.json"));
        }
        fs::write(file, "gateways = []").unwrap();
        fs::create_dir_all(&paths.pi_agent_dir).unwrap();
        fs::write(
            paths.pi_agent_dir.join("models.json"),
            r#"{"providers":{"magpie":{"baseUrl":"http://localhost/v1"}}}"#,
        )
        .unwrap();
        assert_eq!(check(&doctor(&paths), PiMagpieConfig).0, CheckStatus::Fail);
    }

    #[test]
    fn opt_in_overview_isolates_only_classified_agy_credential_errors() {
        let root = tempfile::TempDir::new_in(env::temp_dir().canonicalize().unwrap()).unwrap();
        fs::create_dir_all(root.path().join("home")).unwrap();
        let paths = Paths::from_dirs(
            root.path().join("home"),
            root.path().join("data"),
            None,
            None,
        );
        let codex = AccountEntry {
            provider: AccountProvider::Codex,
            alias: "fixture-codex".into(),
            quota_identity: Some("fixture-owner".into()),
            reauth_identity: Some("fixture-owner".into()),
            reauth_pending: None,
            login_save_state: None,
            login_save_binding: None,
            scope: Some(AccountScope::Desktop),
            codex_home: None,
            email: None,
            active: true,
            auth_method: None,
            project_id: None,
            project_name: None,
            location: None,
            user_tier: None,
        };
        for (error, code) in [
            (
                CoreError::AgyCredentialSessionUnavailable,
                "AGY_CREDENTIAL_SESSION_UNAVAILABLE",
            ),
            (
                CoreError::CredentialInvalid("synthetic-private-marker".into()),
                "CREDENTIAL_INVALID",
            ),
            (
                CoreError::blocked(agy::windows::STORAGE_CONFLICT_MESSAGE),
                "PREFLIGHT_BLOCKED",
            ),
        ] {
            let report = overview_with_agy_result(
                &paths,
                vec![codex.clone()],
                Err(error),
                fixture_status_observations,
            )
            .unwrap();
            assert_eq!(report.accounts, Some(vec![codex.clone()]));
            assert_eq!(
                report.providers.codex.active.as_deref(),
                Some("fixture-codex")
            );
            assert!(report.providers.agy.active.is_none());
            let marker = report.providers.agy.error.unwrap();
            assert_eq!(marker.code, code);
            assert!(marker.details.is_none());
            assert!(!marker.message.contains("synthetic-private-marker"));
        }
        for unknown in [
            CoreError::blocked("Unrelated synthetic AGY preflight"),
            CoreError::Internal("Unknown synthetic failure".into()),
        ] {
            assert!(overview_with_agy_result(
                &paths,
                vec![codex.clone()],
                Err(unknown),
                fixture_status_observations
            )
            .is_err());
        }
        let mut agy = codex.clone();
        agy.provider = AccountProvider::Agy;
        agy.scope = None;
        agy.alias = "fixture-agy".into();
        let report = overview_with_agy_result(
            &paths,
            vec![codex],
            Ok(vec![agy]),
            fixture_status_observations,
        )
        .unwrap();
        assert_eq!(report.accounts.unwrap().len(), 2);
        assert_eq!(report.providers.agy.active.as_deref(), Some("fixture-agy"));
        assert!(report.providers.agy.error.is_none());
    }

    #[test]
    fn status_surfaces_active_sessions_and_tolerates_missing_sources() {
        let root = tempfile::TempDir::new_in(env::temp_dir().canonicalize().unwrap()).unwrap();
        let home = root.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let paths = Paths::from_dirs(home, root.path().join("data"), None, None);
        fs::create_dir_all(&paths.data_dir).unwrap();

        // Test paths alone cannot isolate Windows Credential Manager. Inject
        // the absent synthetic AGY state instead of resolving the actual login.
        assert!(matches!(
            status_with(
                &paths,
                None,
                |_| Err(CoreError::AgyCredentialSessionUnavailable),
                fixture_status_observations
            ),
            Err(CoreError::AgyCredentialSessionUnavailable)
        ));
        let status = status_fixture;
        let report = status(&paths).unwrap();
        assert!(report.active_sessions.is_empty());
        assert_eq!(report.processes[0].pids, vec![11, 22]);
        assert!(report.processes[0].running);
        let denied = "synthetic unreadable Codex inventory";
        assert!(matches!(
            status_with(&paths, None, |_| Ok(None), |_| Err(CoreError::blocked(denied))),
            Err(CoreError::PreflightBlocked { message, details: None }) if message == denied
        ));

        let db_path = paths.gemini_dir().join(AGY_SUMMARIES_DB);
        fs::create_dir_all(db_path.parent().unwrap()).unwrap();
        {
            let db = rusqlite::Connection::open(&db_path).unwrap();
            db.execute_batch(
                "CREATE TABLE conversation_summaries (
                    conversation_id TEXT, workspace_uris TEXT, status TEXT,
                    not_fully_idle INTEGER, last_modified_time INTEGER, title TEXT
                 );
                 INSERT INTO conversation_summaries VALUES
                    ('busy', '[\"file:///D:/demo\"]', 'RUNNING', 0, 30, 'token=fixture-secret'),
                    ('idle', '[\"file:///shared\"]', 'CASCADE_RUN_STATUS_IDLE', 0, 20, 'idle one');",
            )
            .unwrap();
        }
        let codex_home = root.path().join("homes/cw");
        fs::create_dir_all(&codex_home).unwrap();
        crate::codex::headless::bind_job_entries_with_owner(
            &paths.data_dir,
            AccountProvider::Codex,
            "cw",
            &codex_home,
            None,
            Some(&crate::codex::identity::owner_sha256(
                "fixture-user",
                "fixture-account",
            )),
            std::collections::BTreeSet::from(["job-1".to_string()]),
        )
        .unwrap();
        let agy_home = root.path().join("agy-homes/slot-fixture");
        fs::create_dir_all(&agy_home).unwrap();
        crate::codex::headless::bind_job_entries(
            &paths.data_dir,
            AccountProvider::Agy,
            "daily",
            &agy_home,
            None,
            std::collections::BTreeSet::from(["agy-job".to_string()]),
        )
        .unwrap();

        let report = status(&paths).unwrap();
        let busy = report
            .active_sessions
            .iter()
            .find(|session| session.conversation_id.as_deref() == Some("busy"))
            .unwrap();
        assert_eq!(busy.provider, AccountProvider::Agy);
        assert!(busy.interrupted);
        assert_eq!(
            busy.resume_command.as_deref(),
            Some("agy --conversation busy")
        );
        assert_eq!(busy.title.as_deref(), Some("token=[hidden]"));
        assert!(busy.cwd.as_deref().is_some_and(|cwd| cwd.contains("demo")));
        // Busy conversations win; idle ones are not reported alongside them.
        assert!(report
            .active_sessions
            .iter()
            .all(|session| session.conversation_id.as_deref() != Some("idle")));
        let bound = report
            .active_sessions
            .iter()
            .find(|session| session.job_id.as_deref() == Some("job-1"))
            .unwrap();
        assert_eq!(bound.provider, AccountProvider::Codex);
        assert_eq!(bound.alias.as_deref(), Some("cw"));
        assert_eq!(bound.cwd, Some(crate::journal::home_string(&codex_home)));
        assert_eq!(
            bound.resume_command.as_deref(),
            Some(
                "acct run codex --for-job job-1 -- cospan continue --id job-1 --wait --prompt \"Continue\""
            )
        );
        // Without a concrete alternative alias there is no restart hint at all.
        assert_eq!(bound.restart_hint, None);
        // An AGY job has no invented recovery command: `acct run agy --for-job` would
        // only start a blank session, and `agy --conversation` needs a conversation ID.
        let agy_bound = report
            .active_sessions
            .iter()
            .find(|session| session.job_id.as_deref() == Some("agy-job"))
            .unwrap();
        assert_eq!(agy_bound.provider, AccountProvider::Agy);
        assert_eq!(agy_bound.resume_command, None);
        assert_eq!(agy_bound.restart_hint, None);

        // A corrupt database is skipped instead of failing status.
        fs::write(&db_path, b"not a database").unwrap();
        let report = status(&paths).unwrap();
        assert!(report
            .active_sessions
            .iter()
            .all(|session| session.conversation_id.is_none()));
        assert!(report
            .active_sessions
            .iter()
            .any(|session| session.job_id.as_deref() == Some("job-1")));
    }

    #[test]
    fn agy_summaries_are_read_without_creating_or_mutating_sidecars() {
        let root = tempfile::TempDir::new_in(env::temp_dir().canonicalize().unwrap()).unwrap();
        let dir = root.path().join("antigravity-cli");
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("conversation_summaries.db");
        let snapshot = || {
            let mut entries: Vec<_> = fs::read_dir(&dir)
                .unwrap()
                .map(|entry| {
                    let entry = entry.unwrap();
                    let meta = entry.metadata().unwrap();
                    (
                        entry.file_name().to_string_lossy().into_owned(),
                        meta.len(),
                        meta.modified().unwrap(),
                    )
                })
                .collect();
            entries.sort();
            entries
        };

        // A checkpointed WAL database has no sidecars left beside it.
        {
            let db = rusqlite::Connection::open(&db_path).unwrap();
            db.execute_batch(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE conversation_summaries (
                     conversation_id TEXT, workspace_uris TEXT, status TEXT,
                     not_fully_idle INTEGER, last_modified_time INTEGER, title TEXT
                 );
                 INSERT INTO conversation_summaries VALUES
                     ('checkpointed', '[\"file:///D:/demo\"]', 'CASCADE_RUN_STATUS_IDLE', 0, 10, 'idle one'),
                     ('unsafe id', '[\"file:///D:/demo\"]', 'CASCADE_RUN_STATUS_IDLE', 0, 20, 'idle two'),
                     ('no workspace', '[]', 'CASCADE_RUN_STATUS_IDLE', 0, 15, 'idle three');",
            )
            .unwrap();
        }
        let before = snapshot();
        assert_eq!(before.len(), 1);
        let sessions = read_conversations(&db_path).unwrap();
        assert_eq!(sessions.len(), 3);
        // IDs that cannot be quoted into a shell command get no resume command.
        assert_eq!(sessions[0].conversation_id.as_deref(), Some("unsafe id"));
        assert_eq!(sessions[0].resume_command, None);
        // A conversation without a workspace cannot be reopened in place either.
        assert_eq!(sessions[1].conversation_id.as_deref(), Some("no workspace"));
        assert_eq!(sessions[1].cwd, None);
        assert_eq!(sessions[1].resume_command, None);
        assert_eq!(
            sessions[2].resume_command.as_deref(),
            Some("agy --conversation checkpointed")
        );
        assert!(sessions[2]
            .cwd
            .as_deref()
            .is_some_and(|cwd| cwd.contains("demo")));
        assert_eq!(snapshot(), before);

        // A live WAL database keeps its `-wal`; reading it must not touch AGY's files.
        let db = rusqlite::Connection::open(&db_path).unwrap();
        db.execute_batch(
            "INSERT INTO conversation_summaries VALUES
                 ('live', '[\"file:///D:/live\"]', 'RUNNING', 0, 30, 'busy one');",
        )
        .unwrap();
        let before = snapshot();
        assert_eq!(before.len(), 3);
        let sessions = read_conversations(&db_path).unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].conversation_id.as_deref(), Some("live"));
        assert!(sessions[0].interrupted);
        assert_eq!(
            sessions[0].resume_command.as_deref(),
            Some("agy --conversation live")
        );
        // No sidecar is created, removed, or rewritten in AGY's directory.
        assert_eq!(snapshot(), before);
        drop(db);
    }
}
