//! Windows AGY service and switch integration.

use std::{collections::HashMap, io, path::Path, time::Duration};

use acct_protocol::{
    AccountProvider, RecoverData, ServiceAction, ServiceData, ServiceHealth, SessionSummary,
    SwitchData,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Serialize;
use serde_json::json;

use super::{
    mark_tx_recovery_required, read_tx, remove_tx, require_tx_clear, save_tx,
    slots::{
        parse_cli_token, refresh_hash, token_sub, ActiveAgyRecord, AgyOAuthTokenFile, AgyStore,
        AgyVault, JETSKI_TOKEN_PATH, TOKEN_PATH,
    },
    AgyTransactionPayload, AgyTxPhase, SwitchOptions,
};
use crate::{
    paths::Paths,
    vault::{atomic_write, read_bytes, remove_file, OperationLock},
    CoreError,
};

pub const CREDENTIAL_TARGET: &str = "gemini:antigravity";
pub const MAX_CRED_BLOB_BYTES: usize = 2560;
const EXIT_TIMEOUT: Duration = Duration::from_secs(5);
const RESPAWN_TIMEOUT: Duration = Duration::from_secs(3);
const PROCESS_POLL_INTERVAL: Duration = Duration::from_millis(50);

pub trait WindowsCredStore {
    fn read(&self, target: &str) -> Result<Option<Vec<u8>>, CoreError>;
    /// Reject blobs larger than `MAX_CRED_BLOB_BYTES` or containing invalid UTF-8.
    fn write(&self, target: &str, blob: &[u8]) -> Result<(), CoreError>;
    fn delete(&self, target: &str) -> Result<(), CoreError>;
}

pub trait WindowsProcessControl {
    fn list_processes(&self) -> Result<Vec<WindowsProcessInfo>, CoreError>;
    fn terminate(&self, pid: u32) -> Result<(), CoreError>;
    fn sleep(&self, duration: Duration);
    /// Monotonic time for process polling deadlines.
    fn now_millis(&self) -> u64;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub image_path: String,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct WindowsProcesses {
    pub desktop_main_pids: Vec<u32>,
    pub language_server_pids: Vec<u32>,
    pub cli_agy_pids: Vec<u32>,
}

fn image_name(image_path: &str) -> &str {
    image_path.rsplit(['\\', '/']).next().unwrap_or_default()
}

fn full_image_path(path: &str, name: &str) -> Option<String> {
    let path = path.replace('/', "\\").to_ascii_lowercase();
    let directories = if let Some(unc) = path.strip_prefix("\\\\") {
        let mut parts = unc.splitn(3, '\\');
        let server = parts.next()?;
        let share = parts.next()?;
        if !ordinary_path_component(server) || !ordinary_path_component(share) {
            return None;
        }
        parts.next()?
    } else if path.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
        path.get(1..)?.strip_prefix(":\\")?
    } else {
        return None;
    };
    if !directories.split('\\').all(ordinary_path_component)
        || !image_name(&path).eq_ignore_ascii_case(name)
    {
        return None;
    }
    Some(path)
}

fn ordinary_path_component(part: &str) -> bool {
    !part.is_empty() && !part.ends_with(['.', ' ']) && !part.contains([':', '?', '*', '\0'])
}

fn is_language_server(name: &str) -> bool {
    name.get(.."language_server".len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("language_server"))
}

pub fn classify_processes(processes: &[WindowsProcessInfo]) -> WindowsProcesses {
    let images: Vec<_> = processes
        .iter()
        .filter_map(|process| {
            full_image_path(&process.image_path, &process.name).map(|path| (process, path))
        })
        .collect();
    let desktop_roots: HashMap<_, _> = images
        .iter()
        .filter_map(|(process, path)| {
            let (root, image) = path.rsplit_once('\\')?;
            (image == "antigravity.exe"
                && matches!(image_name(root), "antigravity" | "antigravity ide"))
            .then_some((process.pid, root))
        })
        .collect();
    let mut classified = WindowsProcesses::default();
    for (process, path) in &images {
        let desktop_parent = desktop_roots.get(&process.parent_pid);
        let image = image_name(path);
        if desktop_roots.contains_key(&process.pid) {
            if desktop_parent.is_none() {
                classified.desktop_main_pids.push(process.pid);
            }
        } else if is_language_server(image)
            && image.ends_with(".exe")
            && desktop_parent.is_some_and(|root| {
                path.strip_prefix(root)
                    .is_some_and(|suffix| suffix.starts_with('\\'))
            })
        {
            classified.language_server_pids.push(process.pid);
        } else if desktop_parent.is_none() && image == "agy.exe" {
            classified.cli_agy_pids.push(process.pid);
        }
    }
    classified.desktop_main_pids.sort_unstable();
    classified.language_server_pids.sort_unstable();
    classified.cli_agy_pids.sort_unstable();
    classified
}

fn validate_cred_blob(blob: &[u8]) -> Result<(), CoreError> {
    if blob.len() > MAX_CRED_BLOB_BYTES {
        return Err(CoreError::InvalidConfig(format!(
            "The AGY credential exceeds the Windows Credential Manager limit of {MAX_CRED_BLOB_BYTES} bytes"
        )));
    }
    std::str::from_utf8(blob)
        .map_err(|_| CoreError::InvalidConfig("The AGY credential must be UTF-8".into()))?;
    Ok(())
}

fn credential_blob(token: &AgyOAuthTokenFile) -> Result<Vec<u8>, CoreError> {
    let bytes = serde_json::to_vec(token)
        .map_err(|_| CoreError::InvalidConfig("Could not serialize the AGY credential".into()))?;
    validate_cred_blob(&bytes)?;
    Ok(bytes)
}

fn write_and_verify_cred(
    cred_store: &dyn WindowsCredStore,
    bytes: &[u8],
    expected_hash: &str,
) -> Result<(), CoreError> {
    validate_cred_blob(bytes)?;
    cred_store.write(CREDENTIAL_TARGET, bytes)?;
    let actual = cred_store.read(CREDENTIAL_TARGET)?;
    if actual
        .as_deref()
        .and_then(|raw| parse_cli_token(raw).ok())
        .is_some_and(|token| refresh_hash(&token) == expected_hash)
    {
        Ok(())
    } else {
        Err(CoreError::CommandFailed(
            "Windows Credential Manager read-back did not match the AGY target credential".into(),
        ))
    }
}

fn sync_tokens(
    cred_store: &dyn WindowsCredStore,
    gemini_dir: &Path,
    bytes: &[u8],
    expected_hash: &str,
) -> Result<(), CoreError> {
    write_and_verify_cred(cred_store, bytes, expected_hash)?;
    atomic_write(&gemini_dir.join(JETSKI_TOKEN_PATH), bytes)?;
    atomic_write(&gemini_dir.join(TOKEN_PATH), bytes)
}

struct ArchivedCredential {
    token_sub: String,
    hash: String,
    id: String,
}

fn archive_outgoing(
    vault: &mut AgyVault,
    originals: [Option<&[u8]>; 3],
    target_id: &str,
    target_hash: &str,
    previous: &[Option<ArchivedCredential>; 3],
) -> Result<[Option<ArchivedCredential>; 3], CoreError> {
    let mut archived: [Option<ArchivedCredential>; 3] = Default::default();
    let mut seen: HashMap<_, String> = HashMap::new();
    for (index, raw) in originals.into_iter().enumerate() {
        let Some((raw, token)) =
            raw.and_then(|raw| parse_cli_token(raw).ok().map(|token| (raw, token)))
        else {
            continue;
        };
        let hash = refresh_hash(&token);
        if hash == target_hash {
            continue;
        }
        let token_sub = token_sub(&token);
        let prior = previous[index]
            .as_ref()
            .filter(|prior| prior.token_sub == token_sub)
            .or_else(|| {
                // Use another store's outgoing slot only when the association is unique.
                let mut candidates = previous
                    .iter()
                    .flatten()
                    .filter(|p| p.token_sub == token_sub);
                let first = candidates.next()?;
                candidates.all(|p| p.id == first.id).then_some(first)
            });
        let prior_slot = prior.and_then(|p| vault.slot(&p.id));
        let current = vault
            .active_slot(raw, &token)
            .filter(|slot| slot.credential_id != target_id);
        let slot = current.or(prior_slot);
        let sub = slot.map_or_else(|| token_sub.clone(), |slot| slot.account_sub.clone());
        let key = (sub.clone(), hash.clone());
        let id = if let Some(id) = seen.get(&key) {
            id.clone()
        } else if let Some(old) = previous.iter().flatten().find(|p| {
            p.token_sub == token_sub
                && p.hash == hash
                && vault
                    .slot(&p.id)
                    .is_some_and(|slot| slot.account_sub == sub && slot.refresh_hash != hash)
        }) {
            // A stale writeback can report the old token after another store reports a rotation.
            old.id.clone()
        } else {
            let outgoing_id = current
                .or_else(|| {
                    prior_slot.filter(|slot| prior.is_some_and(|p| slot.refresh_hash == p.hash))
                })
                .filter(|slot| slot.account_sub == sub)
                .map(|slot| slot.credential_id.clone());
            vault.archive_outgoing_slot(&sub, outgoing_id.as_deref(), token)?
        };
        seen.insert(key, id.clone());
        archived[index] = Some(ArchivedCredential {
            token_sub,
            hash,
            id,
        });
    }
    Ok(archived)
}

/// Describe the independent `agy.exe` sessions a switch stops.
///
/// Windows exposes no per-process conversation metadata, so each session is keyed by
/// its PID; the interrupt flag tells the UI whether the switch really stopped it.
fn cli_sessions(pids: &[u32], dry_run: bool) -> Vec<SessionSummary> {
    pids.iter()
        .map(|&pid| SessionSummary {
            provider: AccountProvider::Agy,
            pid: Some(pid),
            cwd: None,
            conversation_id: None,
            title: None,
            job_id: None,
            alias: None,
            resume_command: None,
            restart_hint: None,
            interrupted: !dry_run,
        })
        .collect()
}

fn poll_processes(
    control: &dyn WindowsProcessControl,
    deadline: u64,
    ready: impl Fn(&[WindowsProcessInfo]) -> bool,
) -> Result<bool, CoreError> {
    loop {
        if ready(&control.list_processes()?) {
            return Ok(true);
        }
        let remaining = deadline.saturating_sub(control.now_millis());
        if remaining == 0 {
            return Ok(false);
        }
        control.sleep(PROCESS_POLL_INTERVAL.min(Duration::from_millis(remaining)));
    }
}

pub fn switch_with(
    paths: &Paths,
    alias: &str,
    force_stop_external: bool,
    dry_run: bool,
    cred_store: &dyn WindowsCredStore,
    control: &dyn WindowsProcessControl,
) -> Result<SwitchData, CoreError> {
    switch_with_options(
        paths,
        alias,
        SwitchOptions {
            force_stop_external,
            dry_run,
            expected: None,
        },
        cred_store,
        control,
    )
}

fn switch_with_options(
    paths: &Paths,
    alias: &str,
    options: SwitchOptions<'_>,
    cred_store: &dyn WindowsCredStore,
    control: &dyn WindowsProcessControl,
) -> Result<SwitchData, CoreError> {
    let SwitchOptions {
        force_stop_external,
        dry_run,
        expected,
    } = options;
    let store = AgyStore::new(paths);
    let _lock = if dry_run {
        let lock = OperationLock::acquire_existing_shared(&paths.data_dir)?;
        require_tx_clear(&paths.data_dir)?;
        lock
    } else {
        Some(store.lock_clear()?)
    };
    let processes = classify_processes(&control.list_processes()?);
    if !force_stop_external && !processes.cli_agy_pids.is_empty() {
        return Err(CoreError::PreflightBlocked {
            message:
                "Close the running agy.exe sessions or pass --force-stop-external to stop them"
                    .into(),
            details: Some(json!({ "pids": processes.cli_agy_pids })),
        });
    }

    let mut vault = store.load()?;
    let (account, target) = vault.resolve_switch_target(alias)?;
    if let Some(expected) = expected {
        expected.check(
            target,
            super::slots::read_windows_token(paths, cred_store)?.as_deref(),
        )?;
    }
    store.check_switch_idle(&vault, &target.credential_id)?;
    let bytes = credential_blob(&target.token_payload)?;
    let target_hash = refresh_hash(&target.token_payload);
    let mut result = SwitchData {
        dry_run,
        provider: AccountProvider::Agy,
        target_alias: target.alias(account).to_owned(),
        scope: None,
        state_backend: None,
        actions: Vec::new(),
        rollback_available: false,
        sessions: cli_sessions(&processes.cli_agy_pids, dry_run),
    };
    if !processes.cli_agy_pids.is_empty() {
        result
            .actions
            .push("Stop independent agy.exe sessions".into());
    }
    result
        .actions
        .push("Sync Windows Credential Manager and both AGY credential files".into());
    if !processes.language_server_pids.is_empty() {
        result.actions.push(
            "Restart Antigravity language servers and reapply the selected credential".into(),
        );
    }
    if dry_run {
        return Ok(result);
    }

    let gemini_dir = paths.gemini_dir();
    let original_cred = cred_store.read(CREDENTIAL_TARGET)?;
    if let Some(blob) = &original_cred {
        validate_cred_blob(blob)?;
    }
    let original_jetski = read_bytes(&gemini_dir.join(JETSKI_TOKEN_PATH), true)?;
    let original_token = read_bytes(&gemini_dir.join(TOKEN_PATH), true)?;
    // Refuse a corrupt or linked app storage before any credential changes.
    let _ = super::read_app_storage(paths)?;
    let mut payload = AgyTransactionPayload {
        was_running: !processes.desktop_main_pids.is_empty()
            || !processes.language_server_pids.is_empty(),
        target_credential_id: target.credential_id.clone(),
        old_file_existed: original_token.is_some(),
        original_token_b64: original_token.as_ref().map(|raw| STANDARD.encode(raw)),
        original_jetski_b64: original_jetski.as_ref().map(|raw| STANDARD.encode(raw)),
        original_cred_b64: original_cred.as_ref().map(|raw| STANDARD.encode(raw)),
        original_app_storage_b64: None,
        app_storage_existed: false,
        app_storage_prev_username: None,
        app_storage_prev_gcp_tos: None,
        app_storage_written_username: None,
        app_storage_written_gcp_tos: None,
        previous_active: vault.active.clone(),
        interrupted_pids: processes
            .cli_agy_pids
            .iter()
            .chain(&processes.language_server_pids)
            .copied()
            .collect(),
    };
    let set_phase = |phase, payload: &AgyTransactionPayload| {
        save_tx(&paths.data_dir, &store.crypto, "windows", phase, payload)
    };
    set_phase(AgyTxPhase::Stopping, &payload)?;

    let switched = (|| {
        for &pid in &processes.cli_agy_pids {
            control.terminate(pid)?;
        }
        let outgoing = archive_outgoing(
            &mut vault,
            [
                original_cred.as_deref(),
                original_token.as_deref(),
                original_jetski.as_deref(),
            ],
            &payload.target_credential_id,
            &target_hash,
            &[None, None, None],
        )?;
        let target = vault
            .resolve_switch_target(&payload.target_credential_id)?
            .1;
        set_phase(AgyTxPhase::Writing, &payload)?;
        sync_tokens(cred_store, &gemini_dir, &bytes, &target_hash)?;
        // Re-read the latest onboarding state right before changing it so only the
        // two owned keys change and the journal holds their pre-switch values.
        let app_storage = super::prepare_app_storage(paths, &target.token_payload)?;
        if let Some(update) = &app_storage {
            update.record(&mut payload);
            set_phase(AgyTxPhase::Writing, &payload)?;
            update.write()?;
        }
        vault.active = Some(ActiveAgyRecord::new(target, &target.token_payload, &bytes));
        store.save(&vault)?;

        let servers = &processes.language_server_pids;
        if !servers.is_empty() {
            let deadline = control
                .now_millis()
                .saturating_add(EXIT_TIMEOUT.as_millis() as u64);
            for &pid in servers {
                control.terminate(pid)?;
            }
            if !poll_processes(control, deadline, |running| {
                !running.iter().any(|process| servers.contains(&process.pid))
            })? {
                return Err(CoreError::CommandFailed(
                    "Timed out waiting for Antigravity language servers to exit".into(),
                ));
            }
            let observed = [
                cred_store.read(CREDENTIAL_TARGET)?,
                read_bytes(&gemini_dir.join(TOKEN_PATH), true)?,
                read_bytes(&gemini_dir.join(JETSKI_TOKEN_PATH), true)?,
            ];
            let mut writebacks = observed.each_ref().map(|raw| raw.as_deref());
            for (writeback, snapshot) in writebacks.iter_mut().zip([
                &mut payload.original_cred_b64,
                &mut payload.original_token_b64,
                &mut payload.original_jetski_b64,
            ]) {
                if let Some(raw) = writeback.filter(|raw| {
                    parse_cli_token(raw).is_ok_and(|token| refresh_hash(&token) != target_hash)
                }) {
                    *snapshot = Some(STANDARD.encode(raw));
                } else {
                    *writeback = None;
                }
            }
            if writebacks.iter().any(Option::is_some) {
                payload.old_file_existed = payload.original_token_b64.is_some();
                set_phase(AgyTxPhase::Writing, &payload)?;
                archive_outgoing(
                    &mut vault,
                    writebacks,
                    &payload.target_credential_id,
                    &target_hash,
                    &outgoing,
                )?;
                store.save(&vault)?;
            }
            sync_tokens(cred_store, &gemini_dir, &bytes, &target_hash)?;
        }

        set_phase(AgyTxPhase::Starting, &payload)?;
        if !servers.is_empty() {
            let deadline = control
                .now_millis()
                .saturating_add(RESPAWN_TIMEOUT.as_millis() as u64);
            if !poll_processes(control, deadline, |running| {
                !classify_processes(running).language_server_pids.is_empty()
            })? {
                result.actions.push(
                    "Antigravity did not restart its language server within 3 seconds".into(),
                );
            }
        }
        remove_tx(&paths.data_dir)
    })();

    if let Err(error) = switched {
        if let Err(rollback) = restore(&store, cred_store, &payload) {
            return Err(require_recovery(
                paths,
                &format!("Switch failed ({error}). Rollback failed ({rollback})"),
            ));
        }
        return Err(error);
    }
    Ok(result)
}

fn decode_snapshot(encoded: Option<&str>) -> Result<Option<Vec<u8>>, CoreError> {
    encoded
        .map(|value| STANDARD.decode(value))
        .transpose()
        .map_err(|_| {
            CoreError::RecoveryRequired(
                "Invalid AGY credential backup in transaction journal".into(),
            )
        })
}

fn restore_file(path: &Path, bytes: Option<&[u8]>) -> Result<(), CoreError> {
    match bytes {
        Some(bytes) => atomic_write(path, bytes),
        None => match remove_file(path) {
            Err(CoreError::Io(error)) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        },
    }
}

fn restore_credential(
    cred_store: &dyn WindowsCredStore,
    bytes: Option<&[u8]>,
) -> Result<(), CoreError> {
    match bytes {
        Some(blob) => {
            validate_cred_blob(blob)?;
            cred_store.write(CREDENTIAL_TARGET, blob)?;
        }
        None => cred_store.delete(CREDENTIAL_TARGET)?,
    }
    if cred_store.read(CREDENTIAL_TARGET)?.as_deref() != bytes {
        return Err(CoreError::CommandFailed(
            "Windows Credential Manager read-back did not match the AGY backup".into(),
        ));
    }
    Ok(())
}

fn restore(
    store: &AgyStore<'_>,
    cred_store: &dyn WindowsCredStore,
    payload: &AgyTransactionPayload,
) -> Result<(), CoreError> {
    let cred = decode_snapshot(payload.original_cred_b64.as_deref())?;
    let jetski = decode_snapshot(payload.original_jetski_b64.as_deref())?;
    let token = decode_snapshot(payload.original_token_b64.as_deref())?;
    let gemini_dir = store.paths.gemini_dir();
    let restore_active = || {
        let mut vault = store.load()?;
        if vault.active != payload.previous_active {
            vault.active.clone_from(&payload.previous_active);
            store.save(&vault)?;
        }
        Ok(())
    };
    // Attempt every restore so a failure in one store does not leave the others switched.
    for result in [
        restore_credential(cred_store, cred.as_deref()),
        restore_file(&gemini_dir.join(JETSKI_TOKEN_PATH), jetski.as_deref()),
        restore_file(&gemini_dir.join(TOKEN_PATH), token.as_deref()),
        super::restore_app_storage(store.paths, payload),
        restore_active(),
    ] {
        result?;
    }
    remove_tx(&store.paths.data_dir)
}

fn require_recovery(paths: &Paths, failure: &str) -> CoreError {
    let mut message =
        format!("{failure}. Run acct recover agy to recover the pending Windows AGY switch");
    if let Err(error) = mark_tx_recovery_required(&paths.data_dir) {
        message.push_str(&format!(
            ". Could not mark the transaction for recovery ({error})"
        ));
    }
    CoreError::RecoveryRequired(message)
}

pub fn recover_with(
    paths: &Paths,
    cred_store: &dyn WindowsCredStore,
) -> Result<RecoverData, CoreError> {
    let store = AgyStore::new(paths);
    let _lock = store.lock()?;
    let record = read_tx(&paths.data_dir).map_err(|error| {
        CoreError::RecoveryRequired(format!(
            "Could not read the AGY transaction journal ({error})"
        ))
    })?;
    let recovered = if let Some(record) = record {
        if record.platform != "windows" {
            return Err(CoreError::RecoveryRequired(
                "Recover this AGY transaction on Linux".into(),
            ));
        }
        record
            .payload(&store.crypto)
            .and_then(|payload| restore(&store, cred_store, &payload))
            .map_err(|error| require_recovery(paths, &format!("Recovery failed ({error})")))?;
        true
    } else {
        false
    };
    let (status, message) = if recovered {
        ("recovered", "Restored the previous Windows AGY credentials")
    } else {
        ("clean", "No pending Windows AGY transaction")
    };
    Ok(RecoverData {
        provider: AccountProvider::Agy,
        recovered,
        status: status.into(),
        message: message.into(),
        details: None,
    })
}

fn credential_health(raw: Option<Vec<u8>>) -> (&'static str, Option<String>) {
    match raw {
        None => ("missing", None),
        Some(raw) => match parse_cli_token(&raw) {
            Ok(token) => ("valid", Some(refresh_hash(&token))),
            Err(_) => ("invalid", None),
        },
    }
}

pub fn service_with(
    paths: &Paths,
    action: ServiceAction,
    _lines: Option<usize>,
    cred_store: &dyn WindowsCredStore,
    control: &dyn WindowsProcessControl,
) -> Result<ServiceData, CoreError> {
    match action {
        ServiceAction::Status => (),
        ServiceAction::EnableLinger => return Err(CoreError::NotImplemented("Linger is only supported on Linux and WSL".into())),
        ServiceAction::Upgrade => return Err(CoreError::InvalidArgs("Run agy update to upgrade the CLI on Windows. Use acct service agy status to check it".into())),
        _ => return Err(CoreError::InvalidArgs("Start, stop, restart, and logs manage the antigravity-cli-daemon systemd service on Linux. On Windows, use acct service agy status".into())),
    }
    let processes = classify_processes(&control.list_processes()?);
    let gemini_dir = paths.gemini_dir();
    let (credential, cred_hash) = credential_health(cred_store.read(CREDENTIAL_TARGET)?);
    let (jetski, jetski_hash) =
        credential_health(read_bytes(&gemini_dir.join(JETSKI_TOKEN_PATH), true)?);
    let (cli_token, cli_hash) = credential_health(read_bytes(&gemini_dir.join(TOKEN_PATH), true)?);
    let jetski_matches = cred_hash.is_some() && jetski_hash == cred_hash;
    let cli_matches = cred_hash.is_some() && cli_hash == cred_hash;
    Ok(ServiceData {
        action,
        service: desktop_health(&processes),
        version: None,
        logs: Vec::new(),
        details: Some(json!({
            "processes": processes,
            "credential_sync": {
                "in_sync": jetski_matches && cli_matches,
                "credential_manager": credential,
                "jetski": { "state": jetski, "matches_credential_manager": jetski_matches },
                "cli_token": { "state": cli_token, "matches_credential_manager": cli_matches },
            }
        })),
    })
}

fn desktop_health(processes: &WindowsProcesses) -> ServiceHealth {
    ServiceHealth {
        name: "antigravity-desktop".into(),
        running: !processes.desktop_main_pids.is_empty()
            || !processes.language_server_pids.is_empty(),
    }
}

#[cfg(windows)]
pub(crate) use native::health;
#[cfg(windows)]
pub(super) use native::switch_checked;
#[cfg(windows)]
pub use native::{
    process_health, recover, service, switch, RealWindowsCredStore, RealWindowsProcessControl,
};

#[cfg(windows)]
mod native {
    use std::{mem::size_of, ptr::null_mut, thread, time::Instant};

    use acct_protocol::ProcessHealth;
    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND, ERROR_NO_MORE_FILES, HANDLE,
            INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        Security::{
            Credentials::{
                CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW,
                CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
            },
            EqualSid, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER,
        },
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
                TH32CS_SNAPPROCESS,
            },
            Threading::{
                GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
                TerminateProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
                PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
            },
        },
    };

    use super::*;

    pub struct RealWindowsCredStore;

    fn wide_target(target: &str) -> Result<Vec<u16>, CoreError> {
        if target.contains('\0') {
            return Err(CoreError::InvalidArgs(
                "Invalid Windows credential target".into(),
            ));
        }
        Ok(target.encode_utf16().chain([0]).collect())
    }

    impl WindowsCredStore for RealWindowsCredStore {
        fn read(&self, target: &str) -> Result<Option<Vec<u8>>, CoreError> {
            let name = wide_target(target)?;
            let mut credential = null_mut();
            // CredReadW owns the allocation until CredFree, including the blob pointer.
            unsafe {
                if CredReadW(name.as_ptr(), CRED_TYPE_GENERIC, 0, &mut credential) == 0 {
                    let error = io::Error::last_os_error();
                    return if error.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
                        Ok(None)
                    } else {
                        Err(error.into())
                    };
                }
                let blob = &*credential;
                let bytes = if blob.CredentialBlobSize == 0 {
                    Vec::new()
                } else {
                    std::slice::from_raw_parts(
                        blob.CredentialBlob,
                        blob.CredentialBlobSize as usize,
                    )
                    .to_vec()
                };
                CredFree(credential.cast());
                Ok(Some(bytes))
            }
        }

        fn write(&self, target: &str, blob: &[u8]) -> Result<(), CoreError> {
            validate_cred_blob(blob)?;
            let mut name = wide_target(target)?;
            let credential = CREDENTIALW {
                Type: CRED_TYPE_GENERIC,
                TargetName: name.as_mut_ptr(),
                CredentialBlobSize: blob.len() as u32,
                CredentialBlob: blob.as_ptr().cast_mut(),
                Persist: CRED_PERSIST_LOCAL_MACHINE,
                ..Default::default()
            };
            // CredWriteW reads the credential and both buffers during the call.
            if unsafe { CredWriteW(&credential, 0) } == 0 {
                return Err(io::Error::last_os_error().into());
            }
            Ok(())
        }

        fn delete(&self, target: &str) -> Result<(), CoreError> {
            let name = wide_target(target)?;
            if unsafe { CredDeleteW(name.as_ptr(), CRED_TYPE_GENERIC, 0) } == 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(ERROR_NOT_FOUND as i32) {
                    return Err(error.into());
                }
            }
            Ok(())
        }
    }

    pub struct RealWindowsProcessControl {
        start: Instant,
    }

    impl Default for RealWindowsProcessControl {
        fn default() -> Self {
            Self {
                start: Instant::now(),
            }
        }
    }

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    fn token_user(process: HANDLE) -> Result<Vec<usize>, CoreError> {
        let mut token = null_mut();
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let token = OwnedHandle(token);
        let mut length = 0;
        unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut length) };
        if (length as usize) < size_of::<TOKEN_USER>() {
            return Err(io::Error::last_os_error().into());
        }
        // TOKEN_USER and its SID pointer must stay aligned and alive through EqualSid.
        let mut buffer = vec![0usize; (length as usize).div_ceil(size_of::<usize>())];
        if unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                length,
                &mut length,
            )
        } == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        Ok(buffer)
    }

    fn open_process(pid: u32, access: u32) -> Result<Option<OwnedHandle>, CoreError> {
        let handle = unsafe { OpenProcess(access, 0, pid) };
        if !handle.is_null() {
            return Ok(Some(OwnedHandle(handle)));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
            Ok(None)
        } else {
            Err(error.into())
        }
    }

    fn query_process_image(
        process: HANDLE,
        current: &[usize],
    ) -> Result<Option<String>, CoreError> {
        let user = token_user(process)?;
        let same_user = unsafe {
            EqualSid(
                (*current.as_ptr().cast::<TOKEN_USER>()).User.Sid,
                (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid,
            ) != 0
        };
        if !same_user {
            return Ok(None);
        }
        let mut path = vec![0u16; 32768];
        let mut len = path.len() as u32;
        if unsafe { QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut len) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Some(String::from_utf16_lossy(&path[..len as usize])))
    }

    fn process_info(
        entry: &PROCESSENTRY32W,
        current: &[usize],
    ) -> Result<Option<WindowsProcessInfo>, CoreError> {
        let name = String::from_utf16_lossy(
            entry
                .szExeFile
                .split(|&c| c == 0)
                .next()
                .unwrap_or_default(),
        );
        if !name.eq_ignore_ascii_case("antigravity.exe")
            && !name.eq_ignore_ascii_case("agy.exe")
            && !is_language_server(&name)
        {
            return Ok(None);
        }
        let pid = entry.th32ProcessID;
        let Some(process) =
            open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE)?
        else {
            return Ok(None);
        };
        let image_path = match query_process_image(process.0, current) {
            Ok(Some(path)) if full_image_path(&path, &name).is_some() => path,
            Ok(_) => return Ok(None),
            Err(_) if unsafe { WaitForSingleObject(process.0, 0) } == WAIT_OBJECT_0 => {
                return Ok(None)
            }
            Err(error) => return Err(error),
        };
        Ok(Some(WindowsProcessInfo {
            pid,
            parent_pid: entry.th32ParentProcessID,
            name,
            image_path,
        }))
    }

    impl WindowsProcessControl for RealWindowsProcessControl {
        fn list_processes(&self) -> Result<Vec<WindowsProcessInfo>, CoreError> {
            let current = token_user(unsafe { GetCurrentProcess() })?;
            let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
            if snapshot == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error().into());
            }
            let snapshot = OwnedHandle(snapshot);
            let mut entry = PROCESSENTRY32W {
                dwSize: size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            let mut found = unsafe { Process32FirstW(snapshot.0, &mut entry) };
            let mut processes = Vec::new();
            while found != 0 {
                processes.extend(process_info(&entry, &current)?);
                found = unsafe { Process32NextW(snapshot.0, &mut entry) };
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
                return Err(error.into());
            }
            Ok(processes)
        }

        fn terminate(&self, pid: u32) -> Result<(), CoreError> {
            let Some(process) = open_process(pid, PROCESS_TERMINATE | PROCESS_SYNCHRONIZE)? else {
                return Ok(());
            };
            // Hold the process handle while rechecking the current owner, image, and parent.
            let current = classify_processes(&self.list_processes()?);
            if unsafe { WaitForSingleObject(process.0, 0) } == WAIT_OBJECT_0 {
                return Ok(());
            }
            if !current.language_server_pids.contains(&pid) && !current.cli_agy_pids.contains(&pid)
            {
                return Err(CoreError::blocked(format!(
                    "Process {pid} is no longer a verified AGY CLI or Antigravity language server"
                )));
            }
            if unsafe { TerminateProcess(process.0, 1) } == 0 {
                let error = io::Error::last_os_error();
                if unsafe { WaitForSingleObject(process.0, 0) } == WAIT_OBJECT_0 {
                    return Ok(());
                }
                return Err(error.into());
            }
            match unsafe { WaitForSingleObject(process.0, EXIT_TIMEOUT.as_millis() as u32) } {
                WAIT_OBJECT_0 => Ok(()),
                WAIT_TIMEOUT => Err(CoreError::CommandFailed(format!(
                    "Timed out waiting for AGY process {pid} to exit"
                ))),
                _ => Err(io::Error::last_os_error().into()),
            }
        }

        fn sleep(&self, duration: Duration) {
            thread::sleep(duration);
        }

        fn now_millis(&self) -> u64 {
            self.start.elapsed().as_millis() as u64
        }
    }

    pub fn switch(
        paths: &Paths,
        alias: &str,
        force_stop_external: bool,
        dry_run: bool,
    ) -> Result<SwitchData, CoreError> {
        switch_checked(
            paths,
            alias,
            SwitchOptions {
                force_stop_external,
                dry_run,
                expected: None,
            },
        )
    }

    pub(in crate::agy) fn switch_checked(
        paths: &Paths,
        alias: &str,
        options: SwitchOptions<'_>,
    ) -> Result<SwitchData, CoreError> {
        switch_with_options(
            paths,
            alias,
            options,
            &RealWindowsCredStore,
            &RealWindowsProcessControl::default(),
        )
    }

    pub fn recover(paths: &Paths) -> Result<RecoverData, CoreError> {
        recover_with(paths, &RealWindowsCredStore)
    }

    pub fn process_health(_paths: &Paths) -> Vec<ProcessHealth> {
        health().0
    }

    pub(crate) fn health() -> (Vec<ProcessHealth>, Option<ServiceHealth>) {
        let Ok(processes) = RealWindowsProcessControl::default().list_processes() else {
            return (Vec::new(), None);
        };
        let processes = classify_processes(&processes);
        let service = desktop_health(&processes);
        let processes = [
            ("antigravity-desktop", processes.desktop_main_pids),
            ("language_server", processes.language_server_pids),
            ("agy", processes.cli_agy_pids),
        ]
        .into_iter()
        .map(|(name, pids)| ProcessHealth {
            name: name.into(),
            running: !pids.is_empty(),
            pids,
        })
        .collect();
        (processes, Some(service))
    }

    pub fn service(
        paths: &Paths,
        action: ServiceAction,
        lines: Option<usize>,
    ) -> Result<ServiceData, CoreError> {
        service_with(
            paths,
            action,
            lines,
            &RealWindowsCredStore,
            &RealWindowsProcessControl::default(),
        )
    }
}

#[cfg(test)]
mod tests;
