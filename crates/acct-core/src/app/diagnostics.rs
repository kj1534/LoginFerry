use std::path::{Path, PathBuf};

use acct_protocol::{
    AccountEntry, AccountProvider, AccountScope, AgyStatus, CheckStatus, CodexStatus, DoctorCheck,
    DoctorCheckKind, DoctorData, HeadlessSlot, MagpieGatewayRef, MagpieStatus, PendingTransaction,
    ProcessHealth, SessionSummary, StateBackend, StatusData, StatusProviders,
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
    status_with(paths, None)
}

/// Resolve the current login and saved accounts together, with one native identity
/// check at most. The desktop never needs a copy of the conversation database.
pub fn overview(paths: &Paths) -> Result<StatusData, CoreError> {
    let accounts = super::accounts_list(paths, None)?.accounts;
    status_with(paths, Some(accounts))
}

fn status_with(
    paths: &Paths,
    accounts: Option<Vec<AccountEntry>>,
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
            agy::slots::active_alias(paths)?,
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
    let pids = codex_processes()?;
    let mut processes = vec![ProcessHealth {
        name: "codex".into(),
        running: !pids.is_empty(),
        pids,
    }];
    let (agy_processes, agy_service) = agy::health();
    processes.extend(agy_processes);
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
                #[cfg(unix)]
                linger_enabled: agy::linux::linger_enabled(),
                #[cfg(windows)]
                linger_enabled: None,
            },
            magpie,
        },
        recovery_required: !pending_transactions.is_empty(),
        pending_transactions,
        services: agy_service.into_iter().collect(),
        processes,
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
    fn status_surfaces_active_sessions_and_tolerates_missing_sources() {
        let root = tempfile::TempDir::new_in(env::temp_dir().canonicalize().unwrap()).unwrap();
        let home = root.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let paths = Paths::from_dirs(home, root.path().join("data"), None, None);
        fs::create_dir_all(&paths.data_dir).unwrap();

        // Nothing exists yet: status still succeeds with no sessions.
        let report = status(&paths).unwrap();
        assert!(report.active_sessions.is_empty());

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
        crate::codex::headless::bind_job_entries(
            &paths.data_dir,
            AccountProvider::Codex,
            "cw",
            &codex_home,
            None,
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
