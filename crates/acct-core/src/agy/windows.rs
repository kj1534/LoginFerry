//! Windows AGY service and switch integration.

use std::{collections::HashMap, io, path::Path, time::Duration};

use acct_protocol::{
    AccountProvider, AgyConflictReason, AgyCredentialConflict, AgyCredentialSource, ServiceAction,
    ServiceData, ServiceHealth, SessionSummary, SwitchData,
};
#[cfg(any(windows, test))]
use acct_protocol::{ProcessHealth, RecoverData};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[cfg(any(windows, test))]
use super::read_tx;
use super::{
    mark_tx_recovery_required, remove_tx, require_tx_clear, save_tx_payload,
    slots::{
        clear_native_pending, native_lease, parse_cli_token, refresh_hash, token_sub,
        ActiveAgyRecord, AgyOAuthTokenFile, AgyStore, AgyVault, SharedNativeScope,
    },
    AgyTxPhase, SavedAppStorageValue, SwitchOptions,
};
use crate::{
    paths::Paths,
    vault::{atomic_write, encode_json, read_bytes, remove_file, resolved_path, OperationLock},
    CoreError,
};

pub const CREDENTIAL_TARGET: &str = "gemini:antigravity-unified";
pub(crate) const STORAGE_CONFLICT_MESSAGE: &str =
    "AGY credential stores disagree. Confirm the intended account before using it";
pub(crate) const UNIFIED_CLI_PATH: &str = "antigravity-cli/antigravity-oauth-token-unified";
pub(crate) const UNIFIED_DESKTOP_PATH: &str = "jetski-standalone-oauth-token-unified";
#[cfg(windows)]
pub(crate) const FILE_MODE_ENV: &str = "AGY_CLI_FORCE_FILE_TOKEN_STORAGE";
pub const MAX_CRED_BLOB_BYTES: usize = 2560;

// The journal platform discriminates storage layout and mode independently of
// the current process environment. Old Windows records must not be replayed
// against the unified targets.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StorageMode {
    Keyring,
    FileOnly,
}

impl StorageMode {
    #[cfg(windows)]
    pub(crate) fn current() -> Self {
        if std::env::var_os(FILE_MODE_ENV).as_deref() == Some(std::ffi::OsStr::new("1")) {
            Self::FileOnly
        } else {
            Self::Keyring
        }
    }

    fn journal_platform(self) -> &'static str {
        match self {
            Self::Keyring => "windows-unified-keyring-guarded",
            Self::FileOnly => "windows-unified-file-only-guarded",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Keyring => "credential_manager",
            Self::FileOnly => "file_only",
        }
    }
}

// Non-Windows builds expose the portable status decoder, but do not query the registry.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
#[derive(Clone, Copy)]
pub(super) enum ConfiguredFileMode {
    Enabled,
    Disabled,
    Unset,
    Unknown,
}

impl ConfiguredFileMode {
    fn label(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Unset => "unset",
            Self::Unknown => "unknown",
        }
    }

    pub(super) fn matches(self, mode: StorageMode) -> Option<bool> {
        match self {
            Self::Enabled => Some(mode == StorageMode::FileOnly),
            Self::Disabled | Self::Unset => Some(mode == StorageMode::Keyring),
            Self::Unknown => None,
        }
    }
}
fn storage_mode_mismatch(mode: StorageMode, configured: ConfiguredFileMode) -> CoreError {
    // Only fixed, non-secret enum labels; no environment/registry values or paths.
    CoreError::PreflightBlocked {
        message: format!(
            "The current Windows session and user AGY storage configuration do not agree or cannot be confirmed (session={}, user={}). Restart LoginFerry in the intended Windows user session after the mode configuration is established; force-stop does not change storage mode",
            mode.label(),
            configured.label()
        ),
        details: Some(json!({
            "reason":"agy_windows_storage_mode_mismatch",
            "session_mode":mode.label(),
            "user_file_mode":configured.label()
        })),
    }
}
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
    fn terminate(&self, target: &WindowsStopTarget) -> Result<(), CoreError>;
    fn reviewed_cli_image(
        &self,
        _writers: &[WindowsProcessInfo],
    ) -> Result<ReviewedCliImage, CoreError> {
        Err(unverified_cli_image())
    }
    fn sleep(&self, duration: Duration);
    /// Monotonic time for process polling deadlines.
    fn now_millis(&self) -> u64;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WindowsProcessInfo {
    pub pid: u32,
    /// Creation FILETIME from the actual queried process handle.
    pub creation_time: u64,
    pub parent_pid: u32,
    pub name: String,
    pub image_path: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsStopRole {
    ExternalCli,
    LanguageServer,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReviewedCliImage {
    path: std::path::PathBuf,
    generation: [u8; 32],
    changed_at: u64,
}

fn unverified_cli_image() -> CoreError {
    CoreError::blocked(
        "The independent agy.exe cannot be tied to the confirmed per-user native AGY CLI executable. Close that process yourself and prepare the switch again; no unverified process will be stopped",
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsStopTarget {
    pub process: WindowsProcessInfo,
    pub role: WindowsStopRole,
    pub parent: Option<WindowsProcessInfo>,
    reviewed_cli: Option<ReviewedCliImage>,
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

fn related_writer(name: &str) -> bool {
    name.eq_ignore_ascii_case("antigravity.exe")
        || name.eq_ignore_ascii_case("agy.exe")
        || is_language_server(name)
}

/// The list used for termination deliberately excludes unproved installations
/// and orphan servers. Such a process is still a potential native writer.
fn unknown_writer(processes: &[WindowsProcessInfo], classified: &WindowsProcesses) -> bool {
    let desktop_root = |p: &WindowsProcessInfo| {
        let path = full_image_path(&p.image_path, &p.name)?;
        let (root, image) = path.rsplit_once('\\')?;
        (image == "antigravity.exe"
            && matches!(image_name(root), "antigravity" | "antigravity ide"))
        .then(|| root.to_owned())
    };
    processes
        .iter()
        .filter(|p| related_writer(&p.name))
        .any(|p| {
            if classified.desktop_main_pids.contains(&p.pid)
                || classified.language_server_pids.contains(&p.pid)
                || classified.cli_agy_pids.contains(&p.pid)
                || desktop_root(p).is_some()
            {
                return false;
            }
            // An AGY child is not a separately terminable CLI. Only a child
            // inside its verified desktop installation is an understood helper.
            if p.name.eq_ignore_ascii_case("agy.exe") {
                if let Some(root) = processes
                    .iter()
                    .find(|parent| {
                        parent.pid == p.parent_pid && parent.creation_time < p.creation_time
                    })
                    .and_then(desktop_root)
                {
                    if full_image_path(&p.image_path, &p.name).is_some_and(|path| {
                        path.strip_prefix(&root)
                            .is_some_and(|suffix| suffix.starts_with('\\'))
                    }) {
                        return false;
                    }
                }
            }
            true
        })
}

fn unknown_writer_error() -> CoreError {
    CoreError::blocked(
        "A relevant Antigravity or AGY process has an unverified installation or parent (including an orphan language server). Close it yourself or inspect its executable in Task Manager; LoginFerry will not force-stop an unverified process",
    )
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
            .then_some((process.pid, (*process, root)))
        })
        .collect();
    let mut classified = WindowsProcesses::default();
    for (process, path) in &images {
        let candidate_parent = desktop_roots.get(&process.parent_pid);
        let desktop_parent = candidate_parent
            .filter(|(parent, _)| parent.creation_time < process.creation_time)
            .map(|(_, root)| root);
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
        } else if candidate_parent.is_none() && image == "agy.exe" {
            classified.cli_agy_pids.push(process.pid);
        }
    }
    classified.desktop_main_pids.sort_unstable();
    classified.language_server_pids.sort_unstable();
    classified.cli_agy_pids.sort_unstable();
    classified
}

fn stop_target(
    raw: &[WindowsProcessInfo],
    pid: u32,
    role: WindowsStopRole,
) -> Result<WindowsStopTarget, CoreError> {
    let changed =
        || CoreError::blocked("The reviewed AGY process identity or parent changed; inspect again");
    let process = raw
        .iter()
        .find(|p| p.pid == pid)
        .ok_or_else(changed)?
        .clone();
    if process.creation_time == 0 {
        return Err(changed());
    }
    let parent = if role == WindowsStopRole::LanguageServer {
        Some(
            raw.iter()
                .find(|p| p.pid == process.parent_pid && p.creation_time < process.creation_time)
                .ok_or_else(changed)?
                .clone(),
        )
    } else {
        None
    };
    let target = WindowsStopTarget {
        process,
        role,
        parent,
        reviewed_cli: None,
    };
    if !stop_target_matches(&target, raw) {
        return Err(changed());
    }
    Ok(target)
}

fn stop_target_matches(target: &WindowsStopTarget, raw: &[WindowsProcessInfo]) -> bool {
    if !raw.contains(&target.process) || target.process.creation_time == 0 {
        return false;
    }
    let classified = classify_processes(raw);
    match target.role {
        WindowsStopRole::ExternalCli => {
            target.parent.is_none() && classified.cli_agy_pids.contains(&target.process.pid)
        }
        WindowsStopRole::LanguageServer => {
            classified
                .language_server_pids
                .contains(&target.process.pid)
                && target.parent.as_ref().is_some_and(|p| {
                    raw.contains(p)
                        && p.pid == target.process.parent_pid
                        && p.creation_time < target.process.creation_time
                })
        }
    }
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

#[cfg(test)]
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

// Status and save must never invoke a native AGY process. In file-only mode
// they must not require Credential Manager access. A disagreement between
// available selected sources is not a reliable active login.
pub(super) fn read_active_with(
    paths: &Paths,
    cred_store: &dyn WindowsCredStore,
    mode: StorageMode,
) -> Result<Option<Vec<u8>>, CoreError> {
    let dir = paths.gemini_dir();
    let cli = read_bytes(&dir.join(UNIFIED_CLI_PATH), true)?;
    let desktop = read_bytes(&dir.join(UNIFIED_DESKTOP_PATH), true)?;
    let keyring = match mode {
        StorageMode::Keyring => cred_store.read(CREDENTIAL_TARGET)?,
        StorageMode::FileOnly => None,
    };
    let selected = select_active_sources_labeled([
        (AgyCredentialSource::CredentialManager, keyring),
        (AgyCredentialSource::UnifiedCli, cli),
        (AgyCredentialSource::UnifiedDesktop, desktop),
    ])?;
    if selected.is_none() && previous_file_layout_present(&dir)? {
        return Err(CoreError::CredentialInvalid("Only the previous AGY file layout is present. Use a new native authorization in the unified layout".into()));
    }
    Ok(selected)
}

fn previous_file_layout_present(dir: &Path) -> Result<bool, CoreError> {
    // Inspect only the file metadata; never use or migrate an old grant.
    for path in [
        "antigravity-cli/antigravity-oauth-token",
        "jetski-standalone-oauth-token",
    ] {
        let path = dir.join(path);
        crate::vault::reject_reparse_or_symlink(&path)?;
        match std::fs::symlink_metadata(path) {
            Ok(_) => return Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(false)
}

// Quota may rotate isolated credentials. Do not begin a native quota operation
// when the Windows shared credential namespace may contain a competing grant.
#[cfg(any(windows, test))]
fn read_quota_active_with(
    paths: &Paths,
    cred_store: &dyn WindowsCredStore,
    mode: StorageMode,
    configured: ConfiguredFileMode,
) -> Result<Option<Vec<u8>>, CoreError> {
    if configured.matches(mode) != Some(true) {
        return Err(storage_mode_mismatch(mode, configured));
    }
    read_active_with(paths, cred_store, mode)
}

pub(super) fn select_active_sources<const N: usize>(
    sources: [Option<Vec<u8>>; N],
) -> Result<Option<Vec<u8>>, CoreError> {
    select_active_sources_labeled(sources.map(|raw| (AgyCredentialSource::NativeSource, raw)))
}

pub(super) fn select_active_sources_labeled<const N: usize>(
    sources: [(AgyCredentialSource, Option<Vec<u8>>); N],
) -> Result<Option<Vec<u8>>, CoreError> {
    let mut selected = None;
    let mut tokens = Vec::new();
    for (source, raw) in sources {
        if let Some(raw) = raw {
            tokens.push((source, parse_cli_token(&raw)?));
            if selected.is_none() {
                selected = Some(raw);
            }
        }
    }
    let evidence: Vec<_> = tokens
        .iter()
        .map(|(source, token)| (*source, token))
        .collect();
    let conflicts = credential_conflicts(&evidence);
    if !conflicts.is_empty() {
        return Err(CoreError::PreflightBlocked {
            message: STORAGE_CONFLICT_MESSAGE.into(),
            details: Some(json!({"agy_conflicts":conflicts})),
        });
    }
    Ok(selected)
}

#[derive(Clone)]
struct ArchivedCredential {
    hash: String,
    id: String,
}

/// A shared source is disposable only when it is exactly the saved grant or
/// its positively identified same-route, previously backed-up authorization.
/// A refresh hash/slot id alone never overrides contradictory native identity.
fn skip_target_source(
    vault: &AgyVault,
    target_id: &str,
    target_hash: &str,
    raw: &[u8],
    token: &AgyOAuthTokenFile,
) -> Result<bool, CoreError> {
    let conflict = || {
        CoreError::blocked(
            "A native AGY source shares the selected grant or its historical record, but its identity or billing route differs or cannot be confirmed. Inspect the current login and saved authorization before switching",
        )
    };
    let hash = refresh_hash(token);
    let active = vault.active.as_ref().filter(|active| {
        active.credential_id == target_id && active.backed_up_refresh_hash == hash
    });
    if hash != target_hash && active.is_none() {
        return Ok(false);
    }
    let target = vault.slot(target_id).ok_or_else(conflict)?;
    let subject = |t: &AgyOAuthTokenFile| {
        t.id_token
            .as_deref()
            .and_then(super::slots::extract_jwt_sub)
    };
    let email_conflict =
        |a: &str, b: &str| !a.is_empty() && !b.is_empty() && !a.eq_ignore_ascii_case(b);
    if subject(token).is_some_and(|sub| sub != target.account_sub)
        || subject(&target.token_payload).is_some_and(|sub| sub != target.account_sub)
        || email_conflict(&token.id_token_email, &target.token_payload.id_token_email)
        || token.conflicts_with(&target.token_payload)
        || token.region_conflicts_with(&target.token_payload)
    {
        return Err(conflict());
    }
    if hash == target_hash {
        if token == &target.token_payload || same_subject_route(token, &target.token_payload) {
            return Ok(true);
        }
        return Err(conflict());
    }
    let active = active.ok_or_else(conflict)?;
    // Historical proof is scoped to the exact original grant and owner. An
    // old active hash with a different source identity/route is not a backup.
    use sha2::{Digest, Sha256};
    let exact_observed =
        active.refresh_hash == hash && active.token_sha256 == format!("{:x}", Sha256::digest(raw));
    let same_route = same_subject_route(token, &target.token_payload);
    if active.sub != target.account_sub
        || email_conflict(&active.email, &token.id_token_email)
        || email_conflict(&active.email, &target.token_payload.id_token_email)
        || active.refresh_hash != hash
        || !same_route
        || (!exact_observed && subject(token).as_deref() != Some(active.sub.as_str()))
    {
        return Err(conflict());
    }
    Ok(true)
}

fn archive_outgoing(
    vault: &mut AgyVault,
    originals: [Option<&[u8]>; 3],
    target_id: &str,
    target_hash: &str,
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
        if skip_target_source(vault, target_id, target_hash, raw, &token)? {
            // The old shared grant of this exact slot is being replaced by its
            // freshly authorized saved grant, not a new independent account.
            continue;
        }
        let token_sub = token_sub(&token);
        let current = vault
            .active_slot(raw, &token)
            .filter(|slot| slot.credential_id != target_id);
        if current
            .is_some_and(|slot| slot.refresh_hash != hash || vault.switch_pending_conflict(slot))
            || (current.is_none()
                && vault
                    .credentials
                    .iter()
                    .any(|slot| slot.refresh_hash == hash))
        {
            return Err(CoreError::blocked(
                "An outgoing AGY authorization overlaps a saved or pending grant without an exact current match. Verify its saved authorization before switching",
            ));
        }
        let sub = current.map_or_else(|| token_sub.clone(), |slot| slot.account_sub.clone());
        let key = (sub.clone(), hash.clone());
        let id = if let Some(id) = seen.get(&key) {
            id.clone()
        } else {
            let outgoing_id = current
                .filter(|slot| slot.account_sub == sub)
                .map(|slot| slot.credential_id.clone());
            vault.archive_outgoing_slot(&sub, outgoing_id.as_deref(), token)?
        };
        seen.insert(key, id.clone());
        archived[index] = Some(ArchivedCredential { hash, id });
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
        StorageMode::Keyring,
    )
}

#[cfg(any(windows, test))]
fn switch_with_configuration(
    paths: &Paths,
    alias: &str,
    options: SwitchOptions<'_>,
    cred_store: &dyn WindowsCredStore,
    control: &dyn WindowsProcessControl,
    mode: StorageMode,
    configured: ConfiguredFileMode,
) -> Result<SwitchData, CoreError> {
    require_tx_clear(&paths.data_dir)?;
    if configured.matches(mode) != Some(true) {
        return Err(storage_mode_mismatch(mode, configured));
    }
    switch_with_options(paths, alias, options, cred_store, control, mode)
}

type NativeImages = [Option<String>; 3]; // WCM, CLI, Desktop; exact base64 bytes
type AppKeys = Option<[SavedAppStorageValue; 2]>;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WindowsImage {
    native: NativeImages,
    active: Option<ActiveAgyRecord>,
    app: AppKeys,
}

/// New guarded ordinary switch journal. Its distinct platform tags also stop
/// older executables from interpreting this as an unconditional legacy undo.
#[derive(Serialize, Deserialize)]
struct WindowsSwitchJournal {
    platform: String,
    phase: AgyTxPhase,
    root: std::path::PathBuf,
    gemini: std::path::PathBuf,
    app_path: Option<std::path::PathBuf>,
    original: WindowsImage,
    rollback: WindowsImage,
    target: WindowsImage,
    /// At most one exact observed image per intentionally stopped writer group.
    intermediate: Vec<NativeImages>,
}

fn drift() -> CoreError {
    CoreError::RecoveryRequired("An AGY credential source, active record or owned onboarding setting contains an unknown newer value. Preserve the pending journal and inspect the current login locally; no automatic overwrite is allowed".into())
}

fn app_keys(state: &serde_json::Map<String, serde_json::Value>) -> [SavedAppStorageValue; 2] {
    [super::APP_STORAGE_USERNAME, super::APP_STORAGE_GCP_TOS]
        .map(|key| SavedAppStorageValue::from_option(state.get(key).cloned()))
}

fn read_app_keys(paths: &Paths) -> Result<AppKeys, CoreError> {
    Ok(super::read_app_storage(paths)?.map(|storage| app_keys(&storage.state)))
}

fn native_path(paths: &Paths, index: usize) -> Option<std::path::PathBuf> {
    match index {
        0 => None,
        1 => Some(paths.gemini_dir().join(UNIFIED_CLI_PATH)),
        2 => Some(paths.gemini_dir().join(UNIFIED_DESKTOP_PATH)),
        _ => unreachable!("fixed native source index"),
    }
}

fn read_source(
    paths: &Paths,
    cred: &dyn WindowsCredStore,
    mode: StorageMode,
    index: usize,
) -> Result<Option<String>, CoreError> {
    let bytes = match native_path(paths, index) {
        Some(path) => read_bytes(&path, true)?,
        None if mode == StorageMode::Keyring => cred.read(CREDENTIAL_TARGET)?,
        None => None,
    };
    Ok(bytes.map(|raw| STANDARD.encode(raw)))
}

fn current_image(
    store: &AgyStore<'_>,
    cred: &dyn WindowsCredStore,
    mode: StorageMode,
) -> Result<WindowsImage, CoreError> {
    Ok(WindowsImage {
        native: [
            read_source(store.paths, cred, mode, 0)?,
            read_source(store.paths, cred, mode, 1)?,
            read_source(store.paths, cred, mode, 2)?,
        ],
        active: store.load()?.active,
        app: read_app_keys(store.paths)?,
    })
}

impl WindowsSwitchJournal {
    // Under the distinct file-only journal format, None at index zero is
    // an excluded resource, never evidence that WCM was absent.
    fn storage_mode(&self) -> Result<StorageMode, CoreError> {
        match self.platform.as_str() {
            p if p == StorageMode::Keyring.journal_platform() => Ok(StorageMode::Keyring),
            p if p == StorageMode::FileOnly.journal_platform() => {
                if [&self.original, &self.rollback, &self.target]
                    .into_iter()
                    .any(|image| image.native[0].is_some())
                    || self.intermediate.iter().any(|image| image[0].is_some())
                {
                    return Err(drift());
                }
                Ok(StorageMode::FileOnly)
            }
            _ => Err(drift()),
        }
    }

    fn check_binding(&self, paths: &Paths, mode: StorageMode) -> Result<(), CoreError> {
        if self.storage_mode()? != mode
            || self.root != resolved_path(&paths.data_dir)?
            || self.gemini != resolved_path(&paths.gemini_dir())?
            || self.app_path
                != paths
                    .agy_app_storage_path()
                    .as_deref()
                    .map(resolved_path)
                    .transpose()?
            || self.intermediate.len() > 2
        {
            return Err(drift());
        }
        Ok(())
    }

    fn persist(&self, store: &AgyStore<'_>) -> Result<(), CoreError> {
        save_tx_payload(
            &store.paths.data_dir,
            &store.crypto,
            &self.platform,
            self.phase,
            self,
        )
    }

    fn known_source(&self, index: usize, current: &Option<String>) -> bool {
        current == &self.original.native[index]
            || current == &self.rollback.native[index]
            || (self.phase != AgyTxPhase::Stopping && current == &self.target.native[index])
            || self.intermediate.iter().any(|v| current == &v[index])
    }

    fn known_app(&self, current: &AppKeys) -> bool {
        match (current, &self.original.app, &self.target.app) {
            (None, None, None) => true,
            (Some(current), Some(before), Some(target)) => {
                current.iter().enumerate().all(|(i, value)| {
                    value == &before[i]
                        || (self.phase != AgyTxPhase::Stopping && value == &target[i])
                })
            }
            _ => false,
        }
    }

    fn known_active(&self, current: &Option<ActiveAgyRecord>) -> bool {
        current == &self.original.active
            || current == &self.rollback.active
            || (self.phase != AgyTxPhase::Stopping && current == &self.target.active)
    }

    fn known(
        &self,
        store: &AgyStore<'_>,
        cred: &dyn WindowsCredStore,
    ) -> Result<WindowsImage, CoreError> {
        let observed = current_image(store, cred, self.storage_mode()?)?;
        if observed
            .native
            .iter()
            .enumerate()
            .any(|(i, v)| !self.known_source(i, v))
            || !self.known_app(&observed.app)
            || !self.known_active(&observed.active)
        {
            return Err(drift());
        }
        Ok(observed)
    }

    fn exact(
        &self,
        store: &AgyStore<'_>,
        cred: &dyn WindowsCredStore,
        wanted: &WindowsImage,
    ) -> Result<(), CoreError> {
        if current_image(store, cred, self.storage_mode()?)? != *wanted {
            return Err(drift());
        }
        Ok(())
    }

    /// First classify ALL sources, then reclassify before each mutation, then
    /// check the exact source and read it back. Unknown drift stops all further
    /// writes; already-completed steps stay recoverable in the same journal.
    fn transition(
        &self,
        store: &AgyStore<'_>,
        cred: &dyn WindowsCredStore,
        wanted: &WindowsImage,
        guard: impl Fn() -> Result<(), CoreError>,
    ) -> Result<(), CoreError> {
        guard()?;
        self.known(store, cred)?;
        let mode = self.storage_mode()?;
        let first = if mode == StorageMode::FileOnly { 1 } else { 0 };
        for index in first..3 {
            guard()?;
            let observed = self.known(store, cred)?;
            if observed.native[index] == wanted.native[index] {
                continue;
            }
            guard()?;
            if read_source(store.paths, cred, mode, index)? != observed.native[index] {
                return Err(drift());
            }
            let bytes = decode_snapshot(wanted.native[index].as_deref())?;
            match native_path(store.paths, index) {
                Some(path) => restore_file(&path, bytes.as_deref())?,
                None => restore_credential(cred, bytes.as_deref())?,
            }
            if read_source(store.paths, cred, mode, index)? != wanted.native[index] {
                return Err(CoreError::CommandFailed(
                    "AGY credential source read-back did not match the recorded value".into(),
                ));
            }
        }
        guard()?;
        let observed = self.known(store, cred)?;
        if observed.app != wanted.app {
            let Some(keys) = &wanted.app else {
                return Err(drift());
            };
            let Some(mut app) = super::read_app_storage(store.paths)? else {
                return Err(drift());
            };
            if Some(app_keys(&app.state)) != observed.app {
                return Err(drift());
            }
            for (key, value) in [super::APP_STORAGE_USERNAME, super::APP_STORAGE_GCP_TOS]
                .into_iter()
                .zip(keys)
            {
                match value {
                    SavedAppStorageValue::Absent => {
                        app.state.remove(key);
                    }
                    SavedAppStorageValue::Present(value) => {
                        app.state.insert(key.into(), value.clone());
                    }
                }
            }
            guard()?;
            atomic_write(&app.path, &encode_json(&app.state)?)?;
            if read_app_keys(store.paths)? != wanted.app {
                return Err(drift());
            }
        }
        guard()?;
        let observed = self.known(store, cred)?;
        if observed.active != wanted.active {
            let mut vault = store.load()?;
            if vault.active != observed.active {
                return Err(drift());
            }
            vault.active.clone_from(&wanted.active);
            guard()?;
            store.save(&vault)?;
            if store.load()?.active != wanted.active {
                return Err(drift());
            }
        }
        guard()?;
        self.exact(store, cred, wanted)
    }
}

fn writers_idle(control: &dyn WindowsProcessControl) -> Result<(), CoreError> {
    let observed = control.list_processes()?;
    if unknown_writer(&observed, &classify_processes(&observed)) {
        return Err(unknown_writer_error());
    }
    if observed.iter().any(|p| related_writer(&p.name)) {
        return Err(CoreError::RecoveryRequired("Close Antigravity Desktop and AGY CLI before restoring the pending switch; native writers may still be running".into()));
    }
    Ok(())
}

fn require_original_writers(
    control: &dyn WindowsProcessControl,
    original: &[WindowsProcessInfo],
) -> Result<(), CoreError> {
    let raw = control.list_processes()?;
    if unknown_writer(&raw, &classify_processes(&raw)) {
        return Err(unknown_writer_error());
    }
    if raw
        .iter()
        .filter(|p| related_writer(&p.name))
        .any(|p| !original.contains(p))
    {
        return Err(CoreError::RecoveryRequired(
            "A new or replaced AGY process appeared; no unreviewed process will be stopped".into(),
        ));
    }
    Ok(())
}

fn wait_reviewed_reload(
    control: &dyn WindowsProcessControl,
    original: &[WindowsProcessInfo],
    plan: &WindowsProcesses,
    deadline: u64,
) -> Result<bool, CoreError> {
    let targets = plan
        .language_server_pids
        .iter()
        .map(|pid| stop_target(original, *pid, WindowsStopRole::LanguageServer))
        .collect::<Result<Vec<_>, _>>()?;
    if targets.is_empty() {
        no_new_writers(control, original, plan, false)?;
        return Ok(true);
    }
    loop {
        let raw = control.list_processes()?;
        let classified = classify_processes(&raw);
        if unknown_writer(&raw, &classified) || !classified.cli_agy_pids.is_empty() {
            return Err(unknown_writer_error());
        }
        let matches = |writer: &WindowsProcessInfo, old: &WindowsStopTarget| {
            writer.creation_time > old.process.creation_time
                && full_image_path(&writer.image_path, &writer.name)
                    == full_image_path(&old.process.image_path, &old.process.name)
                && classified.language_server_pids.contains(&writer.pid)
                && old
                    .parent
                    .as_ref()
                    .is_some_and(|p| raw.contains(p) && writer.parent_pid == p.pid)
        };
        if raw.iter().filter(|p| related_writer(&p.name)).any(|p| {
            if original.contains(p) {
                return targets.iter().any(|old| old.process == *p);
            }
            !targets.iter().any(|old| matches(p, old))
        }) {
            return Err(CoreError::RecoveryRequired("An unreviewed AGY writer appeared during language server reload; inspect pending state".into()));
        }
        // Multiplicity matters if the same original desktop had several equal-image servers.
        let mut complete = true;
        for old in &targets {
            let expected = targets
                .iter()
                .filter(|other| {
                    other.parent == old.parent
                        && full_image_path(&other.process.image_path, &other.process.name)
                            == full_image_path(&old.process.image_path, &old.process.name)
                })
                .count();
            let observed = raw.iter().filter(|p| matches(p, old)).count();
            if observed > expected {
                return Err(CoreError::RecoveryRequired("More language servers appeared than were reviewed; the reload is not confirmed".into()));
            }
            if observed != expected {
                complete = false;
            }
        }
        if complete {
            return Ok(true);
        }
        let remaining = deadline.saturating_sub(control.now_millis());
        if remaining == 0 {
            return Ok(false);
        }
        control.sleep(PROCESS_POLL_INTERVAL.min(Duration::from_millis(remaining)));
    }
}

fn no_new_writers(
    control: &dyn WindowsProcessControl,
    original_raw: &[WindowsProcessInfo],
    original: &WindowsProcesses,
    servers_allowed: bool,
) -> Result<(), CoreError> {
    let raw = control.list_processes()?;
    let running = classify_processes(&raw);
    if unknown_writer(&raw, &running) {
        return Err(unknown_writer_error());
    }
    if !running.cli_agy_pids.is_empty()
        || raw
            .iter()
            .filter(|p| related_writer(&p.name))
            .any(|p| !original_raw.contains(p))
        || running
            .desktop_main_pids
            .iter()
            .any(|pid| !original.desktop_main_pids.contains(pid))
        || running
            .language_server_pids
            .iter()
            .any(|pid| !servers_allowed || !original.language_server_pids.contains(pid))
    {
        return Err(CoreError::RecoveryRequired("An unexpected AGY process started during the switch. Close it and inspect the pending journal before retrying".into()));
    }
    Ok(())
}

/// A writeback from a just-stopped, previously inspected writer may be a
/// refresh, but a matching email alone is never enough, nor is a different
/// project, license, auth type or another saved grant.
fn same_subject_route(old: &AgyOAuthTokenFile, new: &AgyOAuthTokenFile) -> bool {
    let sub = |token: &AgyOAuthTokenFile| {
        token
            .id_token
            .as_deref()
            .and_then(super::slots::extract_jwt_sub)
    };
    sub(old).zip(sub(new)).is_some_and(|(a, b)| a == b)
        && !old.id_token_email.is_empty()
        && old.id_token_email.eq_ignore_ascii_case(&new.id_token_email)
        && old.replacement_route_matches(new)
}

fn same_rotation_route(old: &AgyOAuthTokenFile, new: &AgyOAuthTokenFile) -> bool {
    same_subject_route(old, new) && old.writer_id == new.writer_id
}

/// Only called after successful termination of a writer group, with an exact
/// pre-exit snapshot. Capture *newly observed* values, not guesses from a vault.
/// Old and newly rotated source images remain in the encrypted journal, and
/// rollback never restores a superseded refresh among equivalent old sources.
fn capture_exit_rotation(
    journal: &mut WindowsSwitchJournal,
    store: &AgyStore<'_>,
    cred: &dyn WindowsCredStore,
    prior: &mut [Option<ArchivedCredential>; 3],
    target_id: &str,
    target_hash: &str,
) -> Result<(), CoreError> {
    // After any target write, the exiting writer could have rotated the old
    // OR selected grant. No heuristic can safely attribute that third value.
    if journal.phase != AgyTxPhase::Stopping {
        return Err(drift());
    }
    let observed = current_image(store, cred, journal.storage_mode()?)?;
    if !journal.known_active(&observed.active) || !journal.known_app(&observed.app) {
        return Err(drift());
    }
    let mut vault = store.load()?;
    if vault.active != observed.active {
        return Err(drift());
    }
    let mut rotations: HashMap<String, (Vec<u8>, AgyOAuthTokenFile, String)> = HashMap::new();
    for index in 0..3 {
        if journal.known_source(index, &observed.native[index]) {
            continue;
        }
        let old = decode_snapshot(journal.rollback.native[index].as_deref())?.ok_or_else(drift)?;
        let new = decode_snapshot(observed.native[index].as_deref())?.ok_or_else(drift)?;
        let old = parse_cli_token(&old)?;
        let new_token = parse_cli_token(&new)?;
        let old_hash = refresh_hash(&old);
        let new_hash = refresh_hash(&new_token);
        let association = prior[index]
            .as_ref()
            .filter(|v| v.hash == old_hash && v.id != target_id)
            .ok_or_else(drift)?;
        let subject = old
            .id_token
            .as_deref()
            .and_then(super::slots::extract_jwt_sub)
            .ok_or_else(drift)?;
        let overlapping = vault.credentials.iter().any(|slot| {
            if slot.credential_id == association.id {
                return false;
            }
            let stored_sub = token_sub(&slot.token_payload);
            let identity = slot.account_sub == subject
                || stored_sub == subject
                || ((slot.account_sub.starts_with("unverified:")
                    || stored_sub.starts_with("unverified:"))
                    && (slot.token_payload.id_token_email.is_empty()
                        || slot
                            .token_payload
                            .id_token_email
                            .eq_ignore_ascii_case(&new_token.id_token_email)));
            identity
                && !slot.token_payload.conflicts_with(&new_token)
                && !slot.token_payload.region_conflicts_with(&new_token)
        });
        if old_hash == target_hash
            || new_hash == target_hash
            || !same_rotation_route(&old, &new_token)
            || overlapping
            || !vault.slot(&association.id).is_some_and(|slot| {
                slot.refresh_hash == old_hash
                    && slot.account_sub == subject
                    && same_rotation_route(&slot.token_payload, &new_token)
                    && slot.health != super::slots::CredentialHealth::Revoked
                    && !vault.switch_pending_conflict(slot)
            })
            || vault.pending_refresh.contains_key(&new_hash)
            || vault
                .pending_refresh
                .values()
                .any(|pending| refresh_hash(pending) == new_hash)
            || vault
                .credentials
                .iter()
                .any(|slot| slot.refresh_hash == new_hash && slot.credential_id != association.id)
        {
            return Err(drift());
        }
        if rotations
            .get(&old_hash)
            .is_some_and(|(_, token, id)| token != &new_token || id != &association.id)
        {
            return Err(drift());
        }
        rotations
            .entry(old_hash)
            .or_insert((new, new_token, association.id.clone()));
    }
    if rotations.is_empty() {
        return Ok(());
    }
    // Persist the outgoing grant in the vault before authorizing any new
    // rollback image. A failure before journaling leaves unknown native drift
    // intact and the encrypted old journal pending, never rewrites it.
    let mut rollback = journal.rollback.clone();
    for (_, token, id) in rotations.values() {
        vault.update_token(id, token.clone())?;
    }
    for index in 0..3 {
        let Some(old) = decode_snapshot(rollback.native[index].as_deref())? else {
            continue;
        };
        let old = parse_cli_token(&old)?;
        let Some((raw, token, id)) = rotations.get(&refresh_hash(&old)) else {
            continue;
        };
        rollback.native[index] = Some(STANDARD.encode(raw));
        if rollback.active.as_ref().is_some_and(|active| {
            active.credential_id == *id && active.backed_up_refresh_hash == refresh_hash(&old)
        }) {
            let slot = vault.slot(id).ok_or_else(drift)?;
            rollback.active = Some(ActiveAgyRecord::new(slot, token, raw));
        }
        prior[index] = Some(ArchivedCredential {
            hash: refresh_hash(token),
            id: id.clone(),
        });
    }
    // The same recorded outgoing id must receive the rotation, not another
    // route or independent saved grant. The pre-exit snapshot remains durable.
    if prior.iter().flatten().any(|association| {
        !vault
            .slot(&association.id)
            .is_some_and(|slot| slot.refresh_hash == association.hash)
    }) {
        return Err(drift());
    }
    if current_image(store, cred, journal.storage_mode()?)? != observed {
        return Err(drift());
    }
    store.save(&vault)?;
    journal.rollback = rollback;
    journal.intermediate.push(observed.native);
    journal.persist(store)
}

fn switch_with_options(
    paths: &Paths,
    alias: &str,
    options: SwitchOptions<'_>,
    cred_store: &dyn WindowsCredStore,
    control: &dyn WindowsProcessControl,
    mode: StorageMode,
) -> Result<SwitchData, CoreError> {
    switch_guarded_options(paths, alias, options, cred_store, control, mode, None, None)
}

fn intent_path_binding(paths: &Paths) -> Result<Vec<u8>, CoreError> {
    let ancestor = |path: &Path| -> Result<_, CoreError> {
        let path = resolved_path(path)?;
        for dir in path.ancestors() {
            if dir.try_exists()? {
                return Ok((
                    path.clone(),
                    dir.to_owned(),
                    crate::native_lock::object_fingerprint(dir)?,
                ));
            }
        }
        Err(CoreError::blocked(
            "Cannot verify AGY physical storage path",
        ))
    };
    let gemini = ancestor(&paths.gemini_dir())?;
    let app = paths
        .agy_app_storage_path()
        .map(|path| {
            let parent = path
                .parent()
                .ok_or_else(|| CoreError::blocked("AGY app storage has no parent"))?;
            Ok::<_, CoreError>((resolved_path(&path)?, ancestor(parent)?))
        })
        .transpose()?;
    encode_json(&(gemini, app))
}

#[cfg(any(windows, test))]
fn switch_intent_with(
    paths: &Paths,
    check: &mut crate::app::agy_switch_intent::Check<'_>,
    cred_store: &dyn WindowsCredStore,
    control: &dyn WindowsProcessControl,
    mode: StorageMode,
    configured: &dyn Fn() -> ConfiguredFileMode,
) -> Result<SwitchData, CoreError> {
    let request = check.request;
    switch_guarded_options(
        paths,
        &request.target_alias,
        SwitchOptions {
            force_stop_external: request.force_stop_external,
            dry_run: check.dry_run(),
            expected: None,
        },
        cred_store,
        control,
        mode,
        Some(check),
        Some(configured),
    )
}

#[allow(clippy::too_many_arguments)]
fn switch_guarded_options(
    paths: &Paths,
    alias: &str,
    options: SwitchOptions<'_>,
    cred_store: &dyn WindowsCredStore,
    control: &dyn WindowsProcessControl,
    mode: StorageMode,
    intent: Option<&mut crate::app::agy_switch_intent::Check<'_>>,
    configured: Option<&dyn Fn() -> ConfiguredFileMode>,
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
    let native = native_lease(paths, SharedNativeScope::Windows, !dry_run)?;
    native.require_clear()?;
    let initial_config = configured.map(|read| read());
    if let Some(config) = initial_config {
        if config.matches(mode) != Some(true) {
            return Err(storage_mode_mismatch(mode, config));
        }
    }
    let verify_mode = || -> Result<(), CoreError> {
        if let Some(read) = configured {
            let now = read();
            if now.matches(mode) != Some(true)
                || initial_config.is_none_or(|old| old.label() != now.label())
            {
                return Err(storage_mode_mismatch(mode, now));
            }
        }
        Ok(())
    };
    let path_binding = intent
        .as_ref()
        .map(|_| intent_path_binding(paths))
        .transpose()?;
    let mut original_raw = control.list_processes()?;
    original_raw.sort_by_key(|process| process.pid);
    let processes = classify_processes(&original_raw);
    if unknown_writer(&original_raw, &processes) {
        return Err(unknown_writer_error());
    }
    if mode == StorageMode::FileOnly && original_raw.iter().any(|p| related_writer(&p.name)) {
        return Err(CoreError::blocked(
            "Close Antigravity Desktop, its language servers, and AGY CLI sessions before switching in file-only mode; their inherited storage mode cannot be confirmed",
        ));
    }
    if !force_stop_external && !processes.cli_agy_pids.is_empty() {
        return Err(CoreError::PreflightBlocked {
            message:
                "Close the running agy.exe sessions or pass --force-stop-external to stop them"
                    .into(),
            details: Some(json!({ "pids": processes.cli_agy_pids })),
        });
    }

    if let Some(check) = intent.as_ref() {
        if !check.request.reload_desktop_servers
            && (!processes.desktop_main_pids.is_empty()
                || !processes.language_server_pids.is_empty())
        {
            return Err(CoreError::blocked(
                "Close Antigravity Desktop or explicitly review its language server reload",
            ));
        }
        if original_raw
            .iter()
            .any(|p| related_writer(&p.name) && p.creation_time == 0)
        {
            return Err(CoreError::blocked(
                "Cannot confirm an AGY writer generation; close it before switching",
            ));
        }
    }
    let reviewed_external = if intent.is_some() && !processes.cli_agy_pids.is_empty() {
        let candidates: Vec<_> = original_raw
            .iter()
            .filter(|p| processes.cli_agy_pids.contains(&p.pid))
            .cloned()
            .collect();
        Some((control.reviewed_cli_image(&candidates)?, candidates))
    } else {
        None
    };
    let verify_external_image = || -> Result<(), CoreError> {
        if let Some((expected, candidates)) = &reviewed_external {
            if control.reviewed_cli_image(candidates)? != *expected {
                return Err(unverified_cli_image());
            }
        }
        Ok(())
    };
    let (mut vault, vault_version) = if intent.is_some() {
        store.load_with_version()?
    } else {
        (store.load()?, None)
    };
    let (account, target) = vault.resolve_switch_target(
        intent
            .as_ref()
            .map_or(alias, |check| check.request.credential_id.as_str()),
    )?;
    if vault.switch_pending_conflict(target) {
        return Err(CoreError::blocked(
            "This saved AGY grant has an unresolved pending refresh or isolated writeback. Verify or restore the saved authorization before switching",
        ));
    }
    if let Some(expected) = expected {
        expected.check(
            target,
            read_active_with(paths, cred_store, mode)?.as_deref(),
        )?;
    }
    store.check_switch_idle(&vault, &target.credential_id)?;
    let bytes = match mode {
        StorageMode::Keyring => credential_blob(&target.token_payload)?,
        StorageMode::FileOnly => serde_json::to_vec(&target.token_payload).map_err(|_| {
            CoreError::InvalidConfig("Could not serialize the AGY credential".into())
        })?,
    };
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
    result.actions.push(match mode {
        StorageMode::Keyring => "Sync Windows Credential Manager and both AGY credential files",
        StorageMode::FileOnly => "Sync both unified AGY credential files; Windows Credential Manager and previous-layout files are not checked or changed",
    }.into());
    if !processes.language_server_pids.is_empty() {
        result.actions.push(
            "Restart Antigravity language servers and reapply the selected credential".into(),
        );
    }
    let gemini_dir = paths.gemini_dir();
    let original_cred = match mode {
        StorageMode::Keyring => cred_store.read(CREDENTIAL_TARGET)?,
        StorageMode::FileOnly => None,
    };
    if let Some(blob) = &original_cred {
        validate_cred_blob(blob)?;
    }
    let original_jetski = read_bytes(&gemini_dir.join(UNIFIED_DESKTOP_PATH), true)?;
    let original_token = read_bytes(&gemini_dir.join(UNIFIED_CLI_PATH), true)?;
    // Unknown native formats must not be reinterpreted or overwritten.
    for raw in [
        original_cred.as_deref(),
        original_token.as_deref(),
        original_jetski.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        let observed = parse_cli_token(raw)?;
        let _ = skip_target_source(&vault, &target.credential_id, &target_hash, raw, &observed)?;
    }
    // Refuse a corrupt or linked app storage before any credential changes.
    let old_app = read_app_keys(paths)?;
    if let Some(check) = intent {
        use acct_protocol::{AgyIntentLayout, AgyIntentProcessPlan, AgyIntentSourcePresence};
        let native_sources = [
            (
                AgyCredentialSource::CredentialManager,
                original_cred.clone(),
            ),
            (AgyCredentialSource::UnifiedCli, original_token.clone()),
            (AgyCredentialSource::UnifiedDesktop, original_jetski.clone()),
        ];
        let mut selected_sources = native_sources.clone();
        if mode == StorageMode::FileOnly {
            selected_sources[0].1 = None;
        }
        let selected_label = selected_sources
            .iter()
            .find(|(_, raw)| raw.is_some())
            .map(|(label, _)| *label);
        let selected = select_active_sources_labeled(selected_sources)?;
        if selected.is_none() && previous_file_layout_present(&gemini_dir)? {
            return Err(CoreError::blocked(
                "Only the previous AGY file layout is present; obtain a new native authorization first",
            ));
        }
        let (current, target_account) = super::intent_binding::observe_intent_accounts(
            &vault,
            account,
            target,
            selected.as_deref(),
            check.request,
        )?;
        let selected_version = encode_json(&selected_label)?;
        let slot_version = encode_json(target)?;
        let app_version = encode_json(&old_app)?;
        let process_version = encode_json(&original_raw)?;
        let external_image_version = reviewed_external
            .as_ref()
            .map(|(image, _)| encode_json(image))
            .transpose()?;
        let mode_version =
            encode_json(&(mode.label(), initial_config.map(ConfiguredFileMode::label)))?;
        let paths_version = path_binding.as_ref().expect("intent path binding");
        let image = WindowsImage {
            native: [
                original_cred.as_deref(),
                original_token.as_deref(),
                original_jetski.as_deref(),
            ]
            .map(|raw| raw.map(|bytes| STANDARD.encode(bytes))),
            active: vault.active.clone(),
            app: old_app.clone(),
        };
        let mut latest = control.list_processes()?;
        latest.sort_by_key(|process| process.pid);
        verify_mode()?;
        verify_external_image()?;
        if latest != original_raw
            || current_image(&store, cred_store, mode)? != image
            || store.raw_version()? != vault_version
            || intent_path_binding(paths)? != *paths_version
        {
            return Err(CoreError::blocked(
                "The AGY native sources, storage path, saved grant or process set changed; prepare again",
            ));
        }
        let sources = native_sources
            .iter()
            .filter(|(source, _)| {
                mode == StorageMode::Keyring || *source != AgyCredentialSource::CredentialManager
            })
            .map(|(source, raw)| AgyIntentSourcePresence {
                source: *source,
                present: raw.is_some(),
            })
            .collect();
        check.observe(
            current,
            target_account,
            if mode == StorageMode::Keyring {
                AgyIntentLayout::WindowsKeyring
            } else {
                AgyIntentLayout::WindowsFileOnly
            },
            sources,
            AgyIntentProcessPlan {
                external_pids: processes.cli_agy_pids.clone(),
                desktop_pids: processes.desktop_main_pids.clone(),
                language_server_pids: processes.language_server_pids.clone(),
                restart_daemon: false,
            },
            &[
                original_cred.as_deref(),
                original_token.as_deref(),
                original_jetski.as_deref(),
                selected.as_deref(),
                Some(&selected_version),
                Some(&slot_version),
                Some(&bytes),
                vault_version.as_deref(),
                Some(&app_version),
                Some(&process_version),
                external_image_version.as_deref(),
                Some(&mode_version),
                Some(paths_version),
            ],
        )?;
    }
    if dry_run {
        return Ok(result);
    }
    let target_id = target.credential_id.clone();
    let target_active = ActiveAgyRecord::new(target, &target.token_payload, &bytes);
    let new_app = old_app.clone().map(|mut keys| {
        if !target.token_payload.id_token_email.trim().is_empty() {
            keys[0] = SavedAppStorageValue::Present(json!(target.token_payload.id_token_email));
        }
        keys[1] = SavedAppStorageValue::Present(json!(if target.token_payload.is_business() {
            "true"
        } else {
            "false"
        }));
        keys
    });
    let original = WindowsImage {
        native: [
            original_cred.as_deref(),
            original_token.as_deref(),
            original_jetski.as_deref(),
        ]
        .map(|raw| raw.map(|v| STANDARD.encode(v))),
        active: vault.active.clone(),
        app: old_app,
    };
    let selected = STANDARD.encode(&bytes);
    let mut journal = WindowsSwitchJournal {
        platform: mode.journal_platform().into(),
        phase: AgyTxPhase::Stopping,
        root: resolved_path(&paths.data_dir)?,
        gemini: resolved_path(&gemini_dir)?,
        app_path: paths
            .agy_app_storage_path()
            .as_deref()
            .map(resolved_path)
            .transpose()?,
        original: original.clone(),
        rollback: original,
        target: WindowsImage {
            native: [
                (mode == StorageMode::Keyring).then(|| selected.clone()),
                Some(selected.clone()),
                Some(selected),
            ],
            active: Some(target_active),
            app: new_app,
        },
        intermediate: Vec::new(),
    };
    journal.check_binding(paths, mode)?;
    journal.exact(&store, cred_store, &journal.original)?;
    verify_mode()?;
    if let Some(expected_paths) = &path_binding {
        verify_external_image()?;
        let mut latest = control.list_processes()?;
        latest.sort_by_key(|process| process.pid);
        if latest != original_raw
            || store.raw_version()? != vault_version
            || intent_path_binding(paths)? != *expected_paths
        {
            return Err(CoreError::blocked(
                "The reviewed AGY inputs changed before dispatch; prepare again",
            ));
        }
    }
    // The persistent resource fence precedes the journal and any native
    // stop/write. A different data directory must not bypass a pending switch.
    native.mark_pending()?;
    if let Err(error) = journal.persist(&store) {
        if super::has_pending_tx(&paths.data_dir)? {
            return Err(require_recovery(
                paths,
                &format!("Could not confirm initial AGY journal ({error})"),
            ));
        }
        clear_native_pending(paths, &native)?;
        return Err(error);
    }

    let switched = (|| {
        // Preserve each old grant before a provider shutdown or target write.
        verify_mode()?;
        require_original_writers(control, &original_raw)?;
        let mut outgoing = archive_outgoing(
            &mut vault,
            [
                original_cred.as_deref(),
                original_token.as_deref(),
                original_jetski.as_deref(),
            ],
            &target_id,
            &target_hash,
        )?;
        journal.exact(&store, cred_store, &journal.original)?;
        store.save(&vault)?;
        let deadline = control
            .now_millis()
            .saturating_add(EXIT_TIMEOUT.as_millis() as u64);
        for &pid in &processes.cli_agy_pids {
            verify_mode()?;
            require_original_writers(control, &original_raw)?;
            verify_external_image()?;
            let mut target = stop_target(&original_raw, pid, WindowsStopRole::ExternalCli)?;
            target.reviewed_cli = reviewed_external.as_ref().map(|(image, _)| image.clone());
            control.terminate(&target)?;
        }
        if !processes.cli_agy_pids.is_empty() {
            if !poll_processes(control, deadline, |running| {
                classify_processes(running).cli_agy_pids.is_empty()
            })? {
                return Err(CoreError::CommandFailed(
                    "Timed out waiting for independent AGY CLI sessions to exit".into(),
                ));
            }
            no_new_writers(control, &original_raw, &processes, true)?;
            capture_exit_rotation(
                &mut journal,
                &store,
                cred_store,
                &mut outgoing,
                &target_id,
                &target_hash,
            )?;
        }
        journal.known(&store, cred_store)?;
        journal.phase = AgyTxPhase::Writing;
        journal.persist(&store)?;
        journal.transition(&store, cred_store, &journal.target, || {
            verify_mode()?;
            no_new_writers(control, &original_raw, &processes, true)
        })?;

        let servers = &processes.language_server_pids;
        if !servers.is_empty() {
            no_new_writers(control, &original_raw, &processes, true)?;
            journal.exact(&store, cred_store, &journal.target)?;
            let deadline = control
                .now_millis()
                .saturating_add(EXIT_TIMEOUT.as_millis() as u64);
            for &pid in servers {
                verify_mode()?;
                require_original_writers(control, &original_raw)?;
                control.terminate(&stop_target(
                    &original_raw,
                    pid,
                    WindowsStopRole::LanguageServer,
                )?)?;
            }
            if !poll_processes(control, deadline, |running| {
                !running.iter().any(|process| servers.contains(&process.pid))
            })? {
                return Err(CoreError::CommandFailed(
                    "Timed out waiting for Antigravity language servers to exit".into(),
                ));
            }
            no_new_writers(control, &original_raw, &processes, false)?;
            // Only exact previously evidenced old/target/intermediate bytes
            // may be reapplied after a target write. A third value could be
            // a newly rotated selected grant; preserve it and the journal.
            journal.known(&store, cred_store)?;
            journal.transition(&store, cred_store, &journal.target, || {
                verify_mode()?;
                no_new_writers(control, &original_raw, &processes, false)
            })?;
        }

        journal.exact(&store, cred_store, &journal.target)?;
        journal.phase = AgyTxPhase::Starting;
        journal.persist(&store)?;
        if path_binding.is_some() {
            let deadline = control
                .now_millis()
                .saturating_add(RESPAWN_TIMEOUT.as_millis() as u64);
            if !wait_reviewed_reload(control, &original_raw, &processes, deadline)? {
                result
                    .actions
                    .push(acct_protocol::AGY_SWITCH_WARNING_RELOAD_INCOMPLETE.into());
            }
        } else if !servers.is_empty() {
            let deadline = control
                .now_millis()
                .saturating_add(RESPAWN_TIMEOUT.as_millis() as u64);
            if !poll_processes(control, deadline, |running| {
                !classify_processes(running).language_server_pids.is_empty()
            })? {
                result.actions.push(
                    "Credentials were switched, but Antigravity did not restart its language server within 3 seconds. Inspect the original desktop; task recovery is not guaranteed".into(),
                );
            }
        }
        // If a respawned native writer changed anything after commit, keep the
        // journal; recovery of Starting is cleanup-only, never a rollback.
        verify_mode()?;
        journal.exact(&store, cred_store, &journal.target)?;
        remove_tx(&paths.data_dir)
    })();

    if let Err(error) = switched {
        if verify_mode().is_err() {
            return Err(require_recovery(
                paths,
                "The Windows AGY storage mode changed during the switch; preserve the pending evidence and restore the original mode before recovery",
            ));
        }
        match recover_guarded(&store, cred_store, mode, control, &native) {
            Ok(true) => {
                clear_native_pending(paths, &native)?;
                result.actions.push(
                    "Confirmed the committed switch and cleaned up its pending journal".into(),
                );
                // The durable Starting phase and target image prove credentials,
                // not the process/reload result that caused the failure. Do not
                // replay the switch or claim that the user's tasks resumed.
                result
                    .actions
                    .push(acct_protocol::AGY_SWITCH_WARNING_PROCESS_UNCONFIRMED.into());
                return Ok(result);
            }
            Ok(false) => {
                clear_native_pending(paths, &native)?;
                return Err(error);
            }
            Err(rollback) => {
                return Err(require_recovery(
                    paths,
                    &format!("Switch failed ({error}). Rollback failed ({rollback})"),
                ));
            }
        }
    }
    clear_native_pending(paths, &native)?;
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

/// Uses the exact *durable* encrypted proof, not an in-memory attempted update
/// whose journal write may itself have failed. True denotes committed cleanup.
fn recover_guarded(
    store: &AgyStore<'_>,
    cred_store: &dyn WindowsCredStore,
    mode: StorageMode,
    control: &dyn WindowsProcessControl,
    native: &crate::native_lock::NativeLockSet,
) -> Result<bool, CoreError> {
    let record = super::read_tx(&store.paths.data_dir)?.ok_or_else(|| {
        CoreError::RecoveryRequired(
            "Pending AGY switch proof is missing; inspect the native state without retrying".into(),
        )
    })?;
    if record.platform != mode.journal_platform() {
        return Err(CoreError::RecoveryRequired("This legacy Windows switch journal has no exact forward-write proof. Preserve it; automatic credential recovery is unsafe. Inspect the current login and saved grants locally".into()));
    }
    let journal: WindowsSwitchJournal = record.payload_as(&store.crypto)?;
    journal.check_binding(store.paths, mode)?;
    if record.phase != journal.phase {
        return Err(drift());
    }
    // Historical guarded journals can be fenced only after their encrypted
    // original path, storage mode and phase independently prove this scope.
    native.mark_pending()?;
    if record.phase == AgyTxPhase::Starting {
        journal.exact(store, cred_store, &journal.target)?;
        remove_tx(&store.paths.data_dir)?;
        return Ok(true);
    }
    if record.phase == AgyTxPhase::Stopping
        && current_image(store, cred_store, mode)? == journal.rollback
    {
        // No forward mutation was authorized during Stopping. The exact
        // rollback image is already present, so cleanup doesn't touch any
        // native credentials even if the original process is still running.
        remove_tx(&store.paths.data_dir)?;
        return Ok(false);
    }
    // An unfinished switch can roll back only with every writer stopped and
    // every source classifiable. Never force-close a process for recovery.
    writers_idle(control)?;
    journal.transition(store, cred_store, &journal.rollback, || {
        writers_idle(control)
    })?;
    remove_tx(&store.paths.data_dir)?;
    Ok(false)
}

fn require_recovery(paths: &Paths, failure: &str) -> CoreError {
    let mut message = format!(
        "{failure}. Preserve the pending Windows AGY switch journal. Close AGY and inspect the current native login before running acct recover agy; an unknown newer value must be resolved locally, not overwritten by repeated recovery attempts"
    );
    if let Err(error) = mark_tx_recovery_required(&paths.data_dir) {
        message.push_str(&format!(
            ". Could not mark the transaction for recovery ({error})"
        ));
    }
    CoreError::RecoveryRequired(message)
}

#[cfg(any(windows, test))]
fn recover_with_mode(
    paths: &Paths,
    cred_store: &dyn WindowsCredStore,
    mode: StorageMode,
    configured: impl FnOnce() -> ConfiguredFileMode,
    control: &dyn WindowsProcessControl,
) -> Result<RecoverData, CoreError> {
    recover_with_mode_impl(paths, cred_store, mode, configured, control, None)
}

#[cfg(any(windows, test))]
fn recover_with_mode_impl(
    paths: &Paths,
    cred_store: &dyn WindowsCredStore,
    mode: StorageMode,
    configured: impl FnOnce() -> ConfiguredFileMode,
    control: &dyn WindowsProcessControl,
    review_binding: Option<&str>,
) -> Result<RecoverData, CoreError> {
    let store = AgyStore::new(paths);
    let _lock = store.lock()?;
    let native = native_lease(paths, SharedNativeScope::Windows, true)?;
    native.require_recovery_scope()?;
    // Reviewed recovery must check the exact metadata generation under
    // both existing operation locks, before reading/decrypting the journal
    // or consulting/modifying any provider state. Never fall back.
    if let Some(binding) = review_binding {
        crate::app::recovery_inspect::verify_review_binding(
            &paths.data_dir,
            AccountProvider::Agy,
            &native,
            binding,
        )?;
    }
    let had_coordination = native.has_pending()?;
    let record = read_tx(&paths.data_dir).map_err(|error| {
        CoreError::RecoveryRequired(format!(
            "Could not read the AGY transaction journal ({error})"
        ))
    })?;
    let mut committed = false;
    let recovered = if let Some(record) = record {
        if record.platform == "windows-unified-file-only-repair" {
            let configured = configured();
            if mode != StorageMode::FileOnly || configured.matches(mode) != Some(true) {
                return Err(CoreError::RecoveryRequired(
                    "AGY conflict repair recovery requires matching Windows file-only storage mode"
                        .into(),
                ));
            }
            super::windows_repair::recover_pending_locked(
                paths, &record, cred_store, control, configured, &native,
            )?;
            clear_native_pending(paths, &native)?;
            return Ok(RecoverData {
                provider: AccountProvider::Agy,
                recovered: true,
                status: "recovered".into(),
                message: "Resolved the pending AGY conflict repair transaction (rolled back incomplete changes or confirmed committed state)".into(),
                details: None,
            });
        }
        if record.platform != mode.journal_platform() {
            if matches!(
                record.platform.as_str(),
                "windows-unified-file-guarded" | "windows-unified-file-repair"
            ) {
                return Err(CoreError::RecoveryRequired("This previous file-only AGY journal may own a Credential Manager entry. Preserve the journal and credentials. Review the original transaction locally in the interactive Windows desktop with the original compatible LoginFerry version; do not switch modes or clear Credential Manager as a recovery shortcut".into()));
            }
            if matches!(
                record.platform.as_str(),
                "windows" | "windows-unified-keyring" | "windows-unified-file"
            ) {
                return Err(CoreError::RecoveryRequired("This legacy Windows switch journal lacks exact forward-write evidence. Preserve it; automatic overwrite is unsafe. Inspect the current login and saved grants locally".into()));
            }
            return Err(CoreError::RecoveryRequired(
                "This AGY transaction belongs to a different storage layout or mode. Preserve it and recover in the matching local environment".into(),
            ));
        }
        // Recovery must respect the current user's storage policy in either
        // direction. The journal format alone does not authorize a replay.
        if configured().matches(mode) != Some(true) {
            return Err(CoreError::RecoveryRequired(
                "Windows AGY recovery requires a confirmed matching user and session storage configuration".into(),
            ));
        }
        if record.phase == AgyTxPhase::Writing {
            writers_idle(control)?;
        }
        committed = recover_guarded(&store, cred_store, mode, control, &native)
            .map_err(|error| require_recovery(paths, &format!("Recovery failed ({error})")))?;
        true
    } else {
        false
    };
    clear_native_pending(paths, &native)?;
    let (status, message) = if committed {
        (
            "recovered",
            "Confirmed the already committed Windows AGY switch and cleared its journal; no credentials were rolled back. The original provider process or language server reload was not verified by recovery. Inspect Antigravity and AGY; task recovery is not guaranteed",
        )
    } else if recovered {
        ("recovered", "Restored the previous Windows AGY credentials")
    } else if had_coordination {
        (
            "clean",
            "No AGY transaction journal remains; cleared this profile's native coordination record. Inspect the current login; no native credential was overwritten",
        )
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

/// Compare credentials internally but expose only fixed disagreement categories.
pub(super) fn credential_conflict_reasons(
    left: &AgyOAuthTokenFile,
    right: &AgyOAuthTokenFile,
) -> Vec<AgyConflictReason> {
    use AgyConflictReason::*;
    let mut reasons = Vec::new();
    if !left.region_is_consistent() || !right.region_is_consistent() {
        reasons.push(InternalRegionConflict);
    }
    if refresh_hash(left) != refresh_hash(right) {
        reasons.push(RefreshGrantMismatch);
    }
    if left
        .id_token
        .as_deref()
        .and_then(super::slots::extract_jwt_sub)
        .zip(
            right
                .id_token
                .as_deref()
                .and_then(super::slots::extract_jwt_sub),
        )
        .is_some_and(|(a, b)| a != b)
    {
        reasons.push(SubjectMismatch);
    }
    if !left.id_token_email.is_empty()
        && !right.id_token_email.is_empty()
        && !left
            .id_token_email
            .eq_ignore_ascii_case(&right.id_token_email)
    {
        reasons.push(EmailMismatch);
    }
    let method_conflict = left
        .auth_method
        .as_ref()
        .zip(right.auth_method.as_ref())
        .is_some_and(|(a, b)| a != b && !(a.is_business() && b.is_business()));
    let wif_conflict = left
        .wif_provider
        .as_deref()
        .filter(|v| !v.trim().is_empty())
        .zip(
            right
                .wif_provider
                .as_deref()
                .filter(|v| !v.trim().is_empty()),
        )
        .is_some_and(|(a, b)| a != b);
    if method_conflict || wif_conflict {
        reasons.push(BillingRouteMismatch);
    }
    if left
        .project_id
        .as_ref()
        .zip(right.project_id.as_ref())
        .is_some_and(|(a, b)| a != b)
    {
        reasons.push(ProjectMismatch);
    }
    if left
        .effective_location()
        .zip(right.effective_location())
        .is_some_and(|(a, b)| !a.eq_ignore_ascii_case(b))
    {
        reasons.push(RegionMismatch);
    }
    if left
        .license_type
        .as_deref()
        .filter(|v| !v.trim().is_empty())
        .zip(
            right
                .license_type
                .as_deref()
                .filter(|v| !v.trim().is_empty()),
        )
        .is_some_and(|(a, b)| !a.eq_ignore_ascii_case(b))
    {
        reasons.push(LicenseTypeMismatch);
    }
    reasons
}

pub(super) fn credentials_disagree(left: &AgyOAuthTokenFile, right: &AgyOAuthTokenFile) -> bool {
    !credential_conflict_reasons(left, right).is_empty()
}

pub(super) fn credential_conflicts(
    evidence: &[(AgyCredentialSource, &AgyOAuthTokenFile)],
) -> Vec<AgyCredentialConflict> {
    let mut conflicts = Vec::new();
    for (i, (source, left)) in evidence.iter().enumerate() {
        if !left.region_is_consistent() {
            conflicts.push(AgyCredentialConflict {
                left: *source,
                right: None,
                reasons: vec![AgyConflictReason::InternalRegionConflict],
            });
        }
        for (right_source, right) in evidence.iter().skip(i + 1) {
            let mut reasons = credential_conflict_reasons(left, right);
            reasons.retain(|r| *r != AgyConflictReason::InternalRegionConflict);
            if !reasons.is_empty() {
                conflicts.push(AgyCredentialConflict {
                    left: *source,
                    right: Some(*right_source),
                    reasons,
                });
            }
        }
    }
    conflicts
}

fn access_expiry_evidence(token: Option<&AgyOAuthTokenFile>) -> &'static str {
    let Some(token) = token else { return "unknown" };
    if token.token.access_token.is_empty() {
        return "missing";
    }
    let Ok(expiry) = chrono::DateTime::parse_from_rfc3339(&token.token.expiry) else {
        return "unknown";
    };
    if expiry.timestamp() <= 0 {
        return "unknown";
    }
    if expiry <= chrono::Utc::now() {
        "expired"
    } else {
        "not_expired"
    }
}

fn credential_health(raw: Option<Vec<u8>>) -> (&'static str, Option<AgyOAuthTokenFile>) {
    match raw {
        None => ("missing", None),
        Some(raw) => match parse_cli_token(&raw) {
            Ok(token) => ("valid", Some(token)),
            Err(_) => ("invalid", None),
        },
    }
}

pub fn service_with(
    paths: &Paths,
    action: ServiceAction,
    lines: Option<usize>,
    cred_store: &dyn WindowsCredStore,
    control: &dyn WindowsProcessControl,
) -> Result<ServiceData, CoreError> {
    service_with_mode(
        paths,
        action,
        lines,
        cred_store,
        control,
        StorageMode::Keyring,
        ConfiguredFileMode::Unknown,
    )
}

fn service_with_mode(
    paths: &Paths,
    action: ServiceAction,
    _lines: Option<usize>,
    cred_store: &dyn WindowsCredStore,
    control: &dyn WindowsProcessControl,
    mode: StorageMode,
    configured: ConfiguredFileMode,
) -> Result<ServiceData, CoreError> {
    match action {
        ServiceAction::Status => (),
        ServiceAction::EnableLinger => return Err(CoreError::NotImplemented("Linger is only supported on Linux and WSL".into())),
        ServiceAction::Upgrade => return Err(CoreError::InvalidArgs("Run agy update to upgrade the CLI on Windows. Use acct service agy status to check it".into())),
        _ => return Err(CoreError::InvalidArgs("Start, stop, restart, and logs manage the antigravity-cli-daemon systemd service on Linux. On Windows, use acct service agy status".into())),
    }
    // Status is an advisory observation, never a new lock-file creation or a
    // native action. Retain an existing resource lease during all readbacks.
    let _native = native_lease(paths, SharedNativeScope::Windows, false)?;
    let processes = classify_processes(&control.list_processes()?);
    let gemini_dir = paths.gemini_dir();
    let (credential, cred_hash) = match mode {
        StorageMode::Keyring => match cred_store.read(CREDENTIAL_TARGET) {
            Ok(raw) => credential_health(raw),
            Err(CoreError::AgyCredentialSessionUnavailable) => ("session_unavailable", None),
            Err(_) => ("unknown", None),
        },
        StorageMode::FileOnly => ("not_checked", None),
    };
    let (jetski, jetski_hash) =
        credential_health(read_bytes(&gemini_dir.join(UNIFIED_DESKTOP_PATH), true)?);
    let (cli_token, cli_hash) =
        credential_health(read_bytes(&gemini_dir.join(UNIFIED_CLI_PATH), true)?);
    let same = |a: &Option<AgyOAuthTokenFile>, b: &Option<AgyOAuthTokenFile>| {
        a.as_ref()
            .zip(b.as_ref())
            .is_some_and(|(left, right)| !credentials_disagree(left, right))
    };
    let jetski_matches = same(&cred_hash, &jetski_hash);
    let cli_matches = same(&cred_hash, &cli_hash);
    let file_sources_match = same(&jetski_hash, &cli_hash);
    let keyring_known =
        mode == StorageMode::Keyring && !matches!(credential, "session_unavailable" | "unknown");
    let in_sync = match mode {
        StorageMode::Keyring if keyring_known => {
            Some(jetski_matches && cli_matches && file_sources_match)
        }
        StorageMode::FileOnly => Some(file_sources_match),
        _ => None,
    };
    // A read is not an authentication check. Don't claim that missing stores,
    // unknown session access or mismatched credentials all mean "not logged in".
    let source_states = match mode {
        StorageMode::Keyring => vec![
            (credential, &cred_hash),
            (cli_token, &cli_hash),
            (jetski, &jetski_hash),
        ],
        StorageMode::FileOnly => vec![(cli_token, &cli_hash), (jetski, &jetski_hash)],
    };
    let mut evidence = Vec::new();
    if mode == StorageMode::Keyring {
        if let Some(token) = cred_hash.as_ref() {
            evidence.push((AgyCredentialSource::CredentialManager, token));
        }
    }
    if let Some(token) = cli_hash.as_ref() {
        evidence.push((AgyCredentialSource::UnifiedCli, token));
    }
    if let Some(token) = jetski_hash.as_ref() {
        evidence.push((AgyCredentialSource::UnifiedDesktop, token));
    }
    let conflicts = credential_conflicts(&evidence);
    let conflict = !conflicts.is_empty();
    let active_state = if source_states
        .iter()
        .any(|(state, _)| *state == "session_unavailable")
    {
        "session_unavailable"
    } else if source_states.iter().any(|(state, _)| *state == "unknown") {
        "unknown"
    } else if source_states.iter().any(|(state, _)| *state == "invalid") {
        "invalid"
    } else if conflict {
        "conflict"
    } else if evidence.is_empty() {
        "missing"
    } else {
        "valid"
    };
    Ok(ServiceData {
        action,
        service: desktop_health(&processes),
        version: None,
        logs: Vec::new(),
        details: Some(json!({
            "processes": processes,
            "credential_sync": {
                "in_sync": in_sync,
                "mode": mode.label(),
                "active_state": active_state,
                "conflicts":conflicts,
                "files_in_sync": file_sources_match,
                "credential_manager": credential,
                "credential_manager_error": (credential == "session_unavailable").then_some("AGY_CREDENTIAL_SESSION_UNAVAILABLE"),
                "residual_keyring": null,
                "credential_manager_guidance": if mode == StorageMode::FileOnly {
                    Some("Credential Manager was not checked. Resolve historical entries separately in the interactive Windows desktop; file-only operations never migrate or clear them.")
                } else if credential == "session_unavailable" {
                    Some("Windows logon session cannot access AGY Credential Manager (os error 1312). Use the interactive desktop or configure file-only mode and restart LoginFerry in that Windows user session.")
                } else { None },
                "user_file_mode": configured.label(),
                "matches_user_mode": configured.matches(mode),
                "running_cli_mode": "unknown",
                "running_desktop_mode": "unknown",
                "previous_file_layout_present": previous_file_layout_present(&gemini_dir)?,
                "credential_manager_access_expiry": access_expiry_evidence(cred_hash.as_ref()),
                "jetski": { "state": jetski, "matches_credential_manager": keyring_known.then_some(jetski_matches), "access_expiry": access_expiry_evidence(jetski_hash.as_ref()) },
                "cli_token": { "state": cli_token, "matches_credential_manager": keyring_known.then_some(cli_matches), "access_expiry": access_expiry_evidence(cli_hash.as_ref()) },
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

#[cfg(any(windows, test))]
fn health_from_inventory(
    raw: Result<Vec<WindowsProcessInfo>, CoreError>,
    independent: bool,
) -> (Vec<ProcessHealth>, Option<ServiceHealth>) {
    let Ok(raw) = raw else {
        return (Vec::new(), None);
    };
    let processes = classify_processes(&raw);
    if independent && unknown_writer(&raw, &processes) {
        // Unclassified related processes are potential active writers,
        // not proof that the provider is idle.
        return (Vec::new(), None);
    }
    let service = desktop_health(&processes);
    let rows = [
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
    (rows, Some(service))
}

#[cfg(windows)]
pub(super) use native::{configured_file_mode, read_quota_active};
#[cfg(windows)]
pub(crate) use native::{health, health_independent, switch_intent};
#[cfg(windows)]
pub use native::{
    process_health, recover, service, switch, RealWindowsCredStore, RealWindowsProcessControl,
};
#[cfg(windows)]
pub(super) use native::{recover_reviewed, switch_checked};

#[cfg(windows)]
mod native {
    use std::{mem::size_of, ptr::null_mut, thread, time::Instant};

    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND,
            ERROR_NO_MORE_FILES, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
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
            Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ},
            Threading::{
                GetCurrentProcess, GetProcessId, GetProcessTimes, OpenProcess, OpenProcessToken,
                QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
                PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
            },
        },
    };

    use super::*;

    fn credential_access_error(error: io::Error) -> CoreError {
        if error.raw_os_error() == Some(1312) {
            CoreError::AgyCredentialSessionUnavailable
        } else {
            error.into()
        }
    }

    // Read the one non-secret configuration flag, not the process environment
    // of any externally running program. Never return its raw registry value.
    pub(in crate::agy) fn configured_file_mode() -> ConfiguredFileMode {
        let key: Vec<u16> = "Environment".encode_utf16().chain([0]).collect();
        let name: Vec<u16> = FILE_MODE_ENV.encode_utf16().chain([0]).collect();
        let mut value = [0u16; 16];
        let mut length = (value.len() * size_of::<u16>()) as u32;
        let result = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                value.as_mut_ptr().cast(),
                &mut length,
            )
        };
        match result {
            0 if length == 4 && value[0] == b'1' as u16 && value[1] == 0 => {
                ConfiguredFileMode::Enabled
            }
            0 if length == 4 && value[0] == b'0' as u16 && value[1] == 0 => {
                ConfiguredFileMode::Disabled
            }
            0 => ConfiguredFileMode::Unknown,
            ERROR_FILE_NOT_FOUND => ConfiguredFileMode::Unset,
            _ => ConfiguredFileMode::Unknown,
        }
    }

    pub(in crate::agy) fn read_quota_active(paths: &Paths) -> Result<Option<Vec<u8>>, CoreError> {
        read_quota_active_with(
            paths,
            &RealWindowsCredStore,
            StorageMode::current(),
            configured_file_mode(),
        )
    }

    pub struct RealWindowsCredStore;

    fn wide_target(target: &str) -> Result<Vec<u16>, CoreError> {
        if target.contains('\0') {
            return Err(CoreError::InvalidArgs(
                "Invalid Windows credential target".into(),
            ));
        }
        Ok(target.encode_utf16().chain([0]).collect())
    }

    // HOME, --data-dir and file-only mode do not virtualize Windows Credential
    // Manager. Unit tests must inject their fake store, even for reads.
    #[cfg(test)]
    fn reject_host_wcm_in_unit_tests() {
        panic!("unit test attempted host WCM access; inject an isolated fixture store")
    }

    impl WindowsCredStore for RealWindowsCredStore {
        fn read(&self, target: &str) -> Result<Option<Vec<u8>>, CoreError> {
            #[cfg(test)]
            reject_host_wcm_in_unit_tests();
            let name = wide_target(target)?;
            let mut credential = null_mut();
            // CredReadW owns the allocation until CredFree, including the blob pointer.
            unsafe {
                if CredReadW(name.as_ptr(), CRED_TYPE_GENERIC, 0, &mut credential) == 0 {
                    let error = io::Error::last_os_error();
                    return if error.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
                        Ok(None)
                    } else {
                        Err(credential_access_error(error))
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
            #[cfg(test)]
            reject_host_wcm_in_unit_tests();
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
                return Err(credential_access_error(io::Error::last_os_error()));
            }
            Ok(())
        }

        fn delete(&self, target: &str) -> Result<(), CoreError> {
            #[cfg(test)]
            reject_host_wcm_in_unit_tests();
            let name = wide_target(target)?;
            if unsafe { CredDeleteW(name.as_ptr(), CRED_TYPE_GENERIC, 0) } == 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(ERROR_NOT_FOUND as i32) {
                    return Err(credential_access_error(error));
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

    fn process_creation_time(process: HANDLE) -> Result<u64, CoreError> {
        use windows_sys::Win32::Foundation::FILETIME;
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        if unsafe { GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user) }
            == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        let time = ((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64;
        if time == 0 {
            return Err(CoreError::blocked(
                "Cannot verify AGY process creation time",
            ));
        }
        Ok(time)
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
            Ok(Some(_)) => {
                return Err(CoreError::blocked(
                    "Could not confirm the executable path of a relevant same-user AGY process; close AGY and inspect Task Manager",
                ));
            }
            Ok(None) => return Ok(None),
            Err(_) if unsafe { WaitForSingleObject(process.0, 0) } == WAIT_OBJECT_0 => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let creation_time = process_creation_time(process.0)?;
        match unsafe { WaitForSingleObject(process.0, 0) } {
            WAIT_OBJECT_0 => return Ok(None),
            WAIT_TIMEOUT => (),
            _ => return Err(io::Error::last_os_error().into()),
        }
        Ok(Some(WindowsProcessInfo {
            pid,
            creation_time,
            parent_pid: entry.th32ParentProcessID,
            name,
            image_path,
        }))
    }

    // Pin the selected image against writes/deletes while checking and, for
    // termination, until the exact process handle has been signalled.
    fn locked_cli_image(path: &Path) -> Result<(ReviewedCliImage, std::fs::File), CoreError> {
        use sha2::{Digest, Sha256};
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::{
            FileBasicInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ,
        };
        if !path.is_absolute()
            || !path
                .file_name()
                .and_then(|v| v.to_str())
                .is_some_and(|v| v.eq_ignore_ascii_case("agy.exe"))
        {
            return Err(unverified_cli_image());
        }
        let path = resolved_path(path).map_err(|_| unverified_cli_image())?;
        let file = std::fs::OpenOptions::new()
            .access_mode(FILE_READ_DATA | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)
            .map_err(|_| unverified_cli_image())?;
        if !file
            .metadata()
            .map_err(|_| unverified_cli_image())?
            .is_file()
        {
            return Err(unverified_cli_image());
        }
        let mut info = FILE_BASIC_INFO::default();
        if unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileBasicInfo,
                (&mut info as *mut FILE_BASIC_INFO).cast(),
                size_of::<FILE_BASIC_INFO>() as u32,
            )
        } == 0
            || info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || info.CreationTime <= 0
            || info.LastWriteTime <= 0
            || info.ChangeTime <= 0
        {
            return Err(unverified_cli_image());
        }
        // Compute identity from the same retained file handle, not a second
        // open that could identify a newly redirected pathname.
        let mut object = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut object) } == 0
            || object.nNumberOfLinks != 1
            || (object.nFileIndexHigh == 0 && object.nFileIndexLow == 0)
            || object.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(unverified_cli_image());
        }
        let mut hash = Sha256::new();
        hash.update(b"LoginFerry.agy-reviewed-cli-image.v1\0");
        for value in [
            object.dwVolumeSerialNumber,
            object.nFileIndexHigh,
            object.nFileIndexLow,
            object.ftCreationTime.dwHighDateTime,
            object.ftCreationTime.dwLowDateTime,
            object.nFileSizeHigh,
            object.nFileSizeLow,
        ] {
            hash.update(value.to_be_bytes());
        }
        hash.update(info.CreationTime.to_be_bytes());
        hash.update(info.LastWriteTime.to_be_bytes());
        hash.update(info.ChangeTime.to_be_bytes());
        let generation = hash.finalize().into();
        let changed_at = info
            .CreationTime
            .max(info.LastWriteTime)
            .max(info.ChangeTime) as u64;
        Ok((
            ReviewedCliImage {
                path,
                generation,
                changed_at,
            },
            file,
        ))
    }

    fn resolved_reviewed_cli() -> Result<ReviewedCliImage, CoreError> {
        let path = super::super::quota::resolve_binary(None).map_err(|_| unverified_cli_image())?;
        let expected = crate::paths::known_folder(windows_sys::core::GUID::from_u128(
            0xf1b32785_6fba_4fcf_9d55_7b8e7f157091,
        ))
        .map_err(|_| unverified_cli_image())?
        .join("agy/bin/agy.exe");
        let (actual, _actual_guard) = locked_cli_image(&path)?;
        let (user_install, _install_guard) = locked_cli_image(&expected)?;
        if actual != user_install {
            return Err(unverified_cli_image());
        }
        Ok(actual)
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

        fn reviewed_cli_image(
            &self,
            writers: &[WindowsProcessInfo],
        ) -> Result<ReviewedCliImage, CoreError> {
            let expected = resolved_reviewed_cli()?;
            if writers.is_empty() {
                return Err(unverified_cli_image());
            }
            for writer in writers {
                let (actual, _guard) = locked_cli_image(Path::new(&writer.image_path))?;
                if actual != expected || actual.changed_at > writer.creation_time {
                    return Err(unverified_cli_image());
                }
            }
            Ok(expected)
        }

        fn terminate(&self, target: &WindowsStopTarget) -> Result<(), CoreError> {
            let pid = target.process.pid;
            let Some(process) = open_process(
                pid,
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
            )?
            else {
                return Ok(());
            };
            let changed = || {
                CoreError::blocked(
                    "The reviewed AGY process was replaced or cannot be verified; no replacement was stopped",
                )
            };
            if unsafe { GetProcessId(process.0) } != pid
                || process_creation_time(process.0)? != target.process.creation_time
            {
                return Err(changed());
            }
            match unsafe { WaitForSingleObject(process.0, 0) } {
                WAIT_OBJECT_0 => return Ok(()),
                WAIT_TIMEOUT => (),
                _ => return Err(io::Error::last_os_error().into()),
            }
            let current = token_user(unsafe { GetCurrentProcess() })?;
            let image = query_process_image(process.0, &current)?;
            if image
                .as_deref()
                .and_then(|path| full_image_path(path, &target.process.name))
                != full_image_path(&target.process.image_path, &target.process.name)
                || image.is_none()
                || !stop_target_matches(target, &self.list_processes()?)
            {
                return Err(changed());
            }
            let _image_guard = if let Some(expected) = &target.reviewed_cli {
                if target.role != WindowsStopRole::ExternalCli {
                    return Err(unverified_cli_image());
                }
                let path = image.as_deref().ok_or_else(unverified_cli_image)?;
                let (actual, guard) = locked_cli_image(Path::new(path))?;
                if actual != *expected
                    || actual.changed_at > target.process.creation_time
                    || resolved_reviewed_cli()? != *expected
                {
                    return Err(unverified_cli_image());
                }
                Some(guard)
            } else {
                None
            };
            // All identity checks and the actual termination use the held handle.
            match unsafe { WaitForSingleObject(process.0, 0) } {
                WAIT_OBJECT_0 => return Ok(()),
                WAIT_TIMEOUT => (),
                _ => return Err(io::Error::last_os_error().into()),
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
        switch_with_configuration(
            paths,
            alias,
            options,
            &RealWindowsCredStore,
            &RealWindowsProcessControl::default(),
            StorageMode::current(),
            configured_file_mode(),
        )
    }

    pub(crate) fn switch_intent(
        paths: &Paths,
        check: &mut crate::app::agy_switch_intent::Check<'_>,
    ) -> Result<SwitchData, CoreError> {
        switch_intent_with(
            paths,
            check,
            &RealWindowsCredStore,
            &RealWindowsProcessControl::default(),
            StorageMode::current(),
            &configured_file_mode,
        )
    }

    pub fn recover(paths: &Paths) -> Result<RecoverData, CoreError> {
        recover_with_mode(
            paths,
            &RealWindowsCredStore,
            StorageMode::current(),
            configured_file_mode,
            &RealWindowsProcessControl::default(),
        )
    }

    pub(in crate::agy) fn recover_reviewed(
        paths: &Paths,
        binding: &str,
    ) -> Result<RecoverData, CoreError> {
        recover_with_mode_impl(
            paths,
            &RealWindowsCredStore,
            StorageMode::current(),
            configured_file_mode,
            &RealWindowsProcessControl::default(),
            Some(binding),
        )
    }
    pub fn process_health(_paths: &Paths) -> Vec<ProcessHealth> {
        health().0
    }

    pub(crate) fn health() -> (Vec<ProcessHealth>, Option<ServiceHealth>) {
        health_from_inventory(RealWindowsProcessControl::default().list_processes(), false)
    }

    pub(crate) fn health_independent() -> (Vec<ProcessHealth>, Option<ServiceHealth>) {
        health_from_inventory(RealWindowsProcessControl::default().list_processes(), true)
    }
    pub fn service(
        paths: &Paths,
        action: ServiceAction,
        lines: Option<usize>,
    ) -> Result<ServiceData, CoreError> {
        service_with_mode(
            paths,
            action,
            lines,
            &RealWindowsCredStore,
            &RealWindowsProcessControl::default(),
            StorageMode::current(),
            configured_file_mode(),
        )
    }
}

#[cfg(test)]
mod tests;
