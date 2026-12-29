//! Read-only and bounded AGY layout evidence. No provider refresh, OAuth,
//! migration, operation lock, credential write, or legacy Windows blob read.
use super::{
    quota,
    slots::{
        parse_cli_token, refresh_hash, token_sub, AccountStatus, AgyCredentialSlot,
        AgyOAuthTokenFile, AgyStore, AgyVault, CredentialHealth,
    },
    windows,
};
use crate::{paths::Paths, redact::redact_text, vault::check_file, CoreError};
use acct_protocol::{
    valid_agy_credential_identity, AgyCredentialConflict, AgyCredentialLayoutData,
    AgyCredentialSource as CredentialSource, AgyLayoutAction as Action,
    AgyLayoutBilling as Billing, AgyLayoutConfiguredMode as Configured, AgyLayoutMode as Mode,
    AgyLayoutPlatform as Platform, AgyLayoutRouteState as Route, AgyLayoutSavedSlot,
    AgyLayoutSourceState as Source, AgyLayoutState as Layout, AgyLayoutVaultState as VaultState,
    AgyLayoutVersionState as VersionState, AgyLoginBilling,
    AgyUnixCredentialLayout as UnixEvidence,
};
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{self, Read},
    path::Path,
};

use std::fs;

const SOURCE_MAX: usize = 256 * 1024;
const SAVED_SLOTS_MAX: usize = 512;

struct Evidence {
    state: Source,
    token: Option<AgyOAuthTokenFile>,
}
impl Evidence {
    fn unknown(state: Source) -> Self {
        Self { state, token: None }
    }
    fn from_raw(raw: Result<Option<Vec<u8>>, CoreError>) -> Self {
        match raw {
            Ok(Some(raw)) if raw.len() <= SOURCE_MAX => match parse_cli_token(&raw) {
                Ok(token) => Self {
                    state: if token.region_is_consistent() {
                        Source::Present
                    } else {
                        Source::Invalid
                    },
                    // Parsed data is internal evidence only, even for an
                    // inconsistent source; projection returns only enums.
                    token: Some(token),
                },
                _ => Self::unknown(Source::Invalid),
            },
            Ok(Some(_)) => Self::unknown(Source::Invalid),
            Ok(None) => Self::unknown(Source::Missing),
            Err(CoreError::AgyCredentialSessionUnavailable) => {
                Self::unknown(Source::SessionUnavailable)
            }
            Err(_) => Self::unknown(Source::UnsafeOrUnavailable),
        }
    }
}

fn bounded_file(path: &Path) -> Result<Option<Vec<u8>>, CoreError> {
    check_file(path)?;
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > SOURCE_MAX as u64 {
        return Err(CoreError::blocked(
            "AGY credential layout source exceeds the diagnostic read limit",
        ));
    }
    let mut raw = Vec::new();
    file.take(SOURCE_MAX as u64 + 1).read_to_end(&mut raw)?;
    if raw.len() > SOURCE_MAX {
        return Err(CoreError::blocked(
            "AGY credential layout source exceeds the diagnostic read limit",
        ));
    }
    Ok(Some(raw))
}

fn current(root: &Path, name: &str) -> Evidence {
    Evidence::from_raw(bounded_file(&root.join(name)))
}

#[cfg(any(windows, test))]
fn legacy_presence(path: &Path) -> Source {
    // Metadata only. Never open or deserialize the previous provider file.
    if check_file(path).is_err() {
        return Source::UnsafeOrUnavailable;
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Source::Present,
        Ok(_) => Source::UnsafeOrUnavailable,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Source::Missing,
        Err(_) => Source::UnsafeOrUnavailable,
    }
}

struct VersionEvidence {
    value: Option<String>,
    state: VersionState,
    supported: Option<bool>,
}
fn probe_version() -> VersionEvidence {
    let Ok(binary) = quota::resolve_binary(None) else {
        return VersionEvidence {
            value: None,
            state: VersionState::Unavailable,
            supported: None,
        };
    };
    // The ONLY process invoked by this diagnostic. No status/usage/login.
    match quota::detected_version(&binary, 3) {
        Ok(version) => VersionEvidence {
            supported: Some(quota::version_supported(&version)),
            value: Some(version),
            state: VersionState::Detected,
        },
        Err(_) => VersionEvidence {
            value: None,
            state: VersionState::Unknown,
            supported: None,
        },
    }
}

struct Input {
    platform: Platform,
    mode: Mode,
    configured: Option<Configured>,
    matches_configuration: Option<bool>,
    cli: Evidence,
    desktop: Evidence,
    manager: Option<Evidence>,
    legacy_cli: Option<Source>,
    legacy_desktop: Option<Source>,
    legacy_manager: Option<Source>,
    unix_file_layout: Option<UnixEvidence>,
    unix_hub_alias: bool,
    unified_cli: Option<Source>,
    unified_desktop: Option<Source>,
    unified_session_marker: Option<Source>,
    credential_user_scope: Option<Source>,
    adc_env_present: bool,
    conflicts: Vec<AgyCredentialConflict>,
}

fn conflict_rows(sources: &[(CredentialSource, &Evidence)]) -> Vec<AgyCredentialConflict> {
    let parsed = sources
        .iter()
        .filter_map(|(source, evidence)| evidence.token.as_ref().map(|token| (*source, token)))
        .collect::<Vec<_>>();
    windows::credential_conflicts(&parsed)
}

#[cfg(any(windows, test))]
fn windows_mode(value: Option<&std::ffi::OsStr>) -> Mode {
    match value.and_then(std::ffi::OsStr::to_str) {
        Some("1") => Mode::FileOnly,
        Some("0") => Mode::CredentialManager,
        None if value.is_none() => Mode::CredentialManager,
        _ => Mode::Unknown,
    }
}

#[cfg(any(windows, test))]
fn windows_input(
    root: &Path,
    mode: Mode,
    configured: windows::ConfiguredFileMode,
    manager: impl FnOnce() -> Result<Option<Vec<u8>>, CoreError>,
) -> Input {
    use windows::{ConfiguredFileMode as Cfg, StorageMode};
    let configured_state = match configured {
        Cfg::Enabled => Configured::Enabled,
        Cfg::Disabled => Configured::Disabled,
        Cfg::Unset => Configured::Unset,
        Cfg::Unknown => Configured::Unknown,
    };
    let cli = current(root, windows::UNIFIED_CLI_PATH);
    let desktop = current(root, windows::UNIFIED_DESKTOP_PATH);
    let manager = if mode == Mode::CredentialManager {
        Evidence::from_raw(manager())
    } else {
        // File-only and unknown storage policy never inspect WCM.
        Evidence::unknown(Source::Unknown)
    };
    let conflicts = conflict_rows(&[
        (CredentialSource::CredentialManager, &manager),
        (CredentialSource::UnifiedCli, &cli),
        (CredentialSource::UnifiedDesktop, &desktop),
    ]);
    Input {
        platform: Platform::Windows,
        mode,
        configured: Some(configured_state),
        matches_configuration: match mode {
            Mode::FileOnly => configured.matches(StorageMode::FileOnly),
            Mode::CredentialManager => configured.matches(StorageMode::Keyring),
            _ => None,
        },
        cli,
        desktop,
        manager: Some(manager),
        legacy_cli: Some(legacy_presence(
            &root.join("antigravity-cli/antigravity-oauth-token"),
        )),
        legacy_desktop: Some(legacy_presence(&root.join("jetski-standalone-oauth-token"))),
        // CredReadW/CredEnumerateW both return credential blobs. Do not fetch
        // the legacy target just to claim present/absent; no verified conversion.
        legacy_manager: Some(Source::Unknown),
        unix_file_layout: None,
        unix_hub_alias: false,
        unified_cli: None,
        unified_desktop: None,
        unified_session_marker: None,
        credential_user_scope: None,
        adc_env_present: false,
        conflicts,
    }
}

#[cfg(any(unix, test))]
fn marker_state(path: &Path) -> Source {
    if crate::vault::reject_reparse_or_symlink(path).is_err() {
        return Source::UnsafeOrUnavailable;
    }
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() || m.is_dir() => Source::Present,
        Ok(_) => Source::UnsafeOrUnavailable,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Source::Missing,
        Err(_) => Source::UnsafeOrUnavailable,
    }
}

#[cfg(any(unix, test))]
fn unix_input(root: &Path) -> Input {
    let old_cli = current(root, "antigravity-cli/antigravity-oauth-token");
    let old_desktop = current(root, "jetski-standalone-oauth-token");
    #[cfg(target_os = "linux")]
    let hub = super::linux::hub_alias::observe(root).ok().flatten();
    #[cfg(target_os = "linux")]
    let unix_hub_alias = hub.is_some();
    #[cfg(not(target_os = "linux"))]
    let unix_hub_alias = false;
    #[cfg(target_os = "linux")]
    let (new_cli, new_desktop) = if let Some(hub) = hub {
        // Both rows denote the same verified physical CLI source, not a
        // second independent credential or writer.
        (
            Evidence::from_raw(Ok(Some(hub.cli.clone()))),
            Evidence::from_raw(Ok(Some(hub.cli))),
        )
    } else {
        (
            current(root, windows::UNIFIED_CLI_PATH),
            current(root, windows::UNIFIED_DESKTOP_PATH),
        )
    };
    #[cfg(not(target_os = "linux"))]
    let (new_cli, new_desktop) = (
        current(root, windows::UNIFIED_CLI_PATH),
        current(root, windows::UNIFIED_DESKTOP_PATH),
    );
    let old = [old_cli.state, old_desktop.state];
    let new = [new_cli.state, new_desktop.state];
    let conflicts = conflict_rows(&[
        (CredentialSource::LegacyCli, &old_cli),
        (CredentialSource::LegacyDesktop, &old_desktop),
        (CredentialSource::UnifiedCli, &new_cli),
        (CredentialSource::UnifiedDesktop, &new_desktop),
    ]);

    let missing = |pair: [Source; 2]| pair.iter().all(|state| *state == Source::Missing);
    let uncertain = |pair: [Source; 2]| {
        pair.iter().any(|state| {
            matches!(
                state,
                Source::UnsafeOrUnavailable | Source::Unknown | Source::SessionUnavailable
            )
        })
    };
    let layout = if uncertain(old) || uncertain(new) {
        UnixEvidence::Unknown
    } else {
        match (missing(old), missing(new)) {
            (false, false) => UnixEvidence::Mixed,
            (false, true) => UnixEvidence::Legacy,
            (true, false) => UnixEvidence::Unified,
            (true, true) => UnixEvidence::Missing,
        }
    };
    let (cli, desktop) = match layout {
        UnixEvidence::Legacy => (old_cli, old_desktop),
        UnixEvidence::Unified => (new_cli, new_desktop),
        UnixEvidence::Missing => (
            Evidence::unknown(Source::Missing),
            Evidence::unknown(Source::Missing),
        ),
        _ => (
            Evidence::unknown(Source::Unknown),
            Evidence::unknown(Source::Unknown),
        ),
    };
    Input {
        platform: Platform::Unix,
        mode: Mode::UnixFiles,
        configured: None,
        matches_configuration: None,
        cli,
        desktop,
        manager: None,
        legacy_cli: Some(old[0]),
        legacy_desktop: Some(old[1]),
        legacy_manager: None,
        unix_file_layout: Some(layout),
        unix_hub_alias,
        unified_cli: Some(new[0]),
        unified_desktop: Some(new[1]),
        unified_session_marker: Some(marker_state(
            &root.join("antigravity-cli/antigravity-oauth-token-unified-session"),
        )),
        credential_user_scope: root
            .parent()
            .map(|p| marker_state(&p.join(".config/antigravity/credential-user-scope"))),
        adc_env_present: false,
        conflicts,
    }
}

fn storage_state(input: &Input) -> Layout {
    if input.unix_file_layout == Some(UnixEvidence::Mixed) || !input.conflicts.is_empty() {
        return Layout::Conflicting;
    }
    if input.unix_file_layout == Some(UnixEvidence::Unknown) {
        return Layout::Unknown;
    }
    let mut sources = vec![&input.cli, &input.desktop];
    if let Some(manager) = input
        .manager
        .as_ref()
        .filter(|_| input.mode == Mode::CredentialManager)
    {
        sources.push(manager);
    }
    let tokens = sources
        .iter()
        .filter_map(|e| e.token.as_ref())
        .collect::<Vec<_>>();
    if input.matches_configuration == Some(false)
        || sources.iter().any(|v| v.state == Source::Invalid)
    {
        return Layout::Conflicting;
    }
    if input.mode == Mode::Unknown
        || sources.iter().any(|v| {
            matches!(
                v.state,
                Source::UnsafeOrUnavailable | Source::SessionUnavailable | Source::Unknown
            )
        })
    {
        return Layout::Unknown;
    }
    if input.platform == Platform::Windows && input.configured == Some(Configured::Unknown) {
        return Layout::Unknown;
    }
    let count = tokens.len();
    if count == 0 {
        if [input.legacy_cli, input.legacy_desktop].contains(&Some(Source::Present)) {
            Layout::LegacyOnly
        } else if [input.legacy_cli, input.legacy_desktop]
            .contains(&Some(Source::UnsafeOrUnavailable))
        {
            Layout::Unknown
        } else {
            Layout::Missing
        }
    } else if input.platform == Platform::Unix
        || (input.mode == Mode::FileOnly && count == 2)
        || (input.mode == Mode::CredentialManager && count == 3)
    {
        Layout::Current
    } else {
        Layout::Partial
    }
}

fn route_billing(token: &AgyOAuthTokenFile) -> Billing {
    match token.auth_method_str() {
        Some("consumer") => Billing::Subscription,
        Some("gcp" | "business") => Billing::Gcp,
        _ => Billing::Unknown,
    }
}

fn alias_for<'a>(
    slot: &'a AgyCredentialSlot,
    accounts: &HashMap<&str, &'a super::slots::AgyAccount>,
) -> &'a str {
    slot.selector
        .as_deref()
        .or_else(|| {
            accounts
                .get(slot.account_sub.as_str())
                .map(|a| a.alias.as_str())
        })
        .unwrap_or("")
}
fn shown_alias(slot: &AgyCredentialSlot, alias: &str, index: usize) -> String {
    let token = &slot.token_payload;
    let safe = redact_text(
        alias,
        &[
            &slot.account_sub,
            &slot.credential_id,
            &slot.refresh_hash,
            &token.token.access_token,
            &token.token.refresh_token,
            token.id_token.as_deref().unwrap_or(""),
        ],
    );
    if safe.is_empty() || safe.contains("[hidden]") || safe.chars().any(char::is_control) {
        format!("账号 #{}", index + 1)
    } else {
        safe.chars().take(128).collect()
    }
}
fn slot_routes(vault: &AgyVault) -> Vec<AgyLayoutSavedSlot> {
    let mut accounts = HashMap::new();
    let mut repeated_accounts = HashSet::new();
    for a in &vault.accounts {
        if accounts.insert(a.sub.as_str(), a).is_some() {
            repeated_accounts.insert(a.sub.as_str());
        }
    }
    let mut ids = HashMap::<&str, usize>::new();
    let mut grants = HashMap::<&str, usize>::new();
    let mut aliases = HashMap::<String, usize>::new();
    for slot in &vault.credentials {
        *ids.entry(&slot.credential_id).or_default() += 1;
        *grants.entry(&slot.refresh_hash).or_default() += 1;
        *aliases
            .entry(alias_for(slot, &accounts).to_lowercase())
            .or_default() += 1;
    }
    let pending = vault
        .pending_refresh
        .values()
        .map(refresh_hash)
        .collect::<HashSet<_>>();
    vault
        .credentials
        .iter()
        .take(SAVED_SLOTS_MAX)
        .enumerate()
        .map(|(index, slot)| {
            let account = accounts.get(slot.account_sub.as_str());
            let alias = alias_for(slot, &accounts);
            let token = &slot.token_payload;
            let billing = route_billing(token);
            let observed_subject = token_sub(token);
            let observed_known = !observed_subject.starts_with("unverified:");
            let complete = match billing {
                Billing::Subscription => AgyLoginBilling::Subscription.matches(
                    token.auth_method_str(),
                    token.project_id.as_deref(),
                    token.effective_location(),
                ),
                Billing::Gcp => token
                    .project_id
                    .as_ref()
                    .zip(token.effective_location())
                    .is_some_and(|(project, region)| {
                        AgyLoginBilling::Gcp {
                            project_id: project.clone(),
                            location: Some(region.into()),
                        }
                        .is_valid()
                    }),
                Billing::Unknown => false,
            };
            let contradictory = !token.region_is_consistent()
                || (billing == Billing::Subscription && token.project_id.is_some())
                || (observed_known && observed_subject != slot.account_sub)
                || slot.refresh_hash != refresh_hash(token)
                || repeated_accounts.contains(slot.account_sub.as_str())
                || ids.get(slot.credential_id.as_str()) != Some(&1)
                || grants.get(slot.refresh_hash.as_str()) != Some(&1)
                || aliases.get(&alias.to_lowercase()) != Some(&1);
            let route = if contradictory {
                Route::Conflicting
            } else if slot.health == CredentialHealth::Revoked
                || account.is_some_and(|a| a.disabled || a.status == AccountStatus::Revoked)
            {
                Route::Unusable
            } else if vault.pending_refresh.contains_key(&slot.refresh_hash)
                || pending.contains(&slot.refresh_hash)
            {
                Route::PendingRotation
            } else if account.is_none()
                || alias.is_empty()
                || slot.account_sub.is_empty()
                || slot.account_sub.starts_with("unverified:")
                || !valid_agy_credential_identity(&slot.credential_id)
                || (!observed_known && slot.health != CredentialHealth::Valid)
            {
                Route::Unverified
            } else if !complete {
                Route::Incomplete
            } else {
                Route::Exact
            };
            AgyLayoutSavedSlot {
                alias: shown_alias(slot, alias, index),
                billing,
                route,
            }
        })
        .collect()
}

fn report(
    input: Input,
    version: VersionEvidence,
    vault: Result<Option<AgyVault>, CoreError>,
) -> AgyCredentialLayoutData {
    let layout = storage_state(&input);
    let (vault_state, saved_slot_count, saved_slots) = match vault {
        Ok(Some(vault)) => (
            VaultState::Loaded,
            vault.credentials.len(),
            slot_routes(&vault),
        ),
        Ok(None) => (VaultState::Missing, 0, vec![]),
        Err(_) => (VaultState::Unreadable, 0, vec![]),
    };
    let session_unavailable = input
        .manager
        .as_ref()
        .is_some_and(|m| m.state == Source::SessionUnavailable);
    let action = if layout == Layout::Conflicting {
        Action::ResolveConflict
    } else if session_unavailable {
        Action::OpenInteractiveUserSession
    } else if layout == Layout::Unknown || vault_state == VaultState::Unreadable {
        Action::Unknown
    } else if version.supported == Some(false) {
        Action::InspectUnsupportedVersion
    } else if version.state != VersionState::Detected {
        Action::Unknown
    } else if matches!(
        layout,
        Layout::LegacyOnly | Layout::Missing | Layout::Partial
    ) {
        Action::NativeReauth
    } else {
        Action::None
    };
    let unix_native_writes_supported = input.unix_file_layout.map(|observed| {
        let expected = version.value.as_deref().and_then(|v| {
            let parts = v
                .split('.')
                .map(|p| p.parse::<u64>())
                .collect::<Result<Vec<_>, _>>()
                .ok()?;
            let [a, b, c] = parts.as_slice() else {
                return None;
            };
            if (*a, *b, *c) <= (1, 5, 27) {
                Some(UnixEvidence::Legacy)
            } else if (*a, *b, *c) == (1, 6, 4) {
                Some(UnixEvidence::Unified)
            } else {
                None
            }
        });
        let compatible = Some(observed) == expected
            || (version.value.as_deref() == Some("1.6.4") && observed == UnixEvidence::Legacy)
            || (expected == Some(UnixEvidence::Legacy) && observed == UnixEvidence::Missing);
        expected.is_some()
            && compatible
            && !input.unix_hub_alias
            && input.desktop.state == Source::Missing
            && !matches!(layout, Layout::Conflicting | Layout::Unknown)
    });
    AgyCredentialLayoutData {
        platform: input.platform,
        agy_version: version.value,
        version_state: version.state,
        version_supported: version.supported,
        mode: input.mode,
        configured_file_mode: input.configured,
        mode_matches_configuration: input.matches_configuration,
        cli: input.cli.state,
        desktop: input.desktop.state,
        credential_manager: input.manager.map(|e| e.state),
        legacy_cli: input.legacy_cli,
        legacy_desktop: input.legacy_desktop,
        legacy_credential_manager: input.legacy_manager,
        unix_file_layout: input.unix_file_layout,
        unified_cli: input.unified_cli,
        unified_desktop: input.unified_desktop,
        unified_session_marker: input.unified_session_marker,
        credential_user_scope: input.credential_user_scope,
        adc_env_present: input.adc_env_present,
        unix_native_writes_supported,
        conflicts: input.conflicts,
        layout_state: layout,
        vault_state,
        saved_slot_count,
        saved_slots,
        recommended_action: action,
        legacy_conversion_verified: false,
    }
}

/// Inspect only the current user's local storage and existing vault. The sole
/// child process is a bounded --version probe. No automatic provider conversion.
pub fn credential_layout(paths: &Paths) -> AgyCredentialLayoutData {
    let root = paths.gemini_dir();
    #[cfg(windows)]
    let mut input = {
        use windows::WindowsCredStore;
        windows_input(
            &root,
            windows_mode(std::env::var_os(windows::FILE_MODE_ENV).as_deref()),
            windows::configured_file_mode(),
            || windows::RealWindowsCredStore.read(windows::CREDENTIAL_TARGET),
        )
    };
    #[cfg(unix)]
    let mut input = unix_input(&root);
    input.adc_env_present = std::env::var_os("AGY_ADC_AUTH").is_some();
    #[cfg(unix)]
    if let Some(path) = paths.agy_app_storage_path() {
        if let Some(parent) = path.parent() {
            input.credential_user_scope = Some(marker_state(&parent.join("credential-user-scope")));
        }
    }
    let version = match crate::maintenance_cli::managed_run_guard(
        paths,
        acct_protocol::maintenance_cli::CliTool::Agy,
    ) {
        Ok(_guard) => probe_version(),
        Err(_) => VersionEvidence {
            value: None,
            state: VersionState::Unknown,
            supported: None,
        },
    };
    report(input, version, AgyStore::new(paths).load_readonly())
}

#[cfg(test)]
mod tests;
