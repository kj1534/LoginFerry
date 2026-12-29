use std::{
    fs, io,
    path::{Path, PathBuf},
};

use acct_protocol::{ProcessHealth, RecoverData, ServiceAction, ServiceData, SwitchData};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::{
    paths::Paths,
    vault::{
        atomic_write, decode_json, encode_json, read_bytes, reject_reparse_or_symlink, remove_file,
        VaultCrypto,
    },
    CoreError,
};

pub(crate) mod intent_binding;
mod layout;
mod settings_route;
pub use layout::credential_layout;
pub use settings_route::SettingsRouteRecord;
#[cfg(any(unix, test))]
pub mod linux;
pub mod quota;
pub mod slots;
pub mod windows;
#[cfg(any(windows, test))]
pub mod windows_repair;

pub use slots::list_checked as list;

#[cfg(unix)]
use self::linux as platform;
#[cfg(windows)]
use self::windows as platform;

/// An optional in-memory condition carried into the transaction lock. Both the
/// selected credential and the active login must still match the preview.
#[derive(PartialEq, Eq)]
pub(crate) struct Confirmation {
    active: Option<[u8; 32]>,
    slot: String,
    refresh_hash: String,
}

impl Confirmation {
    pub(crate) fn new(slot: &slots::AgyCredentialSlot, active: Option<&[u8]>) -> Self {
        Self {
            active: active.map(|raw| Sha256::digest(raw).into()),
            slot: slot.credential_id.clone(),
            refresh_hash: slot.refresh_hash.clone(),
        }
    }

    fn check(
        &self,
        slot: &slots::AgyCredentialSlot,
        active: Option<&[u8]>,
    ) -> Result<(), CoreError> {
        if *self != Self::new(slot, active) {
            return Err(CoreError::blocked(
                "AGY credentials changed. Refresh the account list and confirm again",
            ));
        }
        Ok(())
    }

    pub(crate) fn switch(
        &self,
        paths: &Paths,
        alias: &str,
        dry_run: bool,
    ) -> Result<SwitchData, CoreError> {
        platform::switch_checked(
            paths,
            alias,
            SwitchOptions {
                force_stop_external: false,
                dry_run,
                expected: Some(self),
            },
        )
    }
}

struct SwitchOptions<'a> {
    force_stop_external: bool,
    dry_run: bool,
    expected: Option<&'a Confirmation>,
}

pub fn switch(
    paths: &Paths,
    alias: &str,
    force_stop_external: bool,
    dry_run: bool,
) -> Result<SwitchData, CoreError> {
    platform::switch(paths, alias, force_stop_external, dry_run)
}

pub(crate) fn switch_intent(
    paths: &Paths,
    check: &mut crate::app::agy_switch_intent::Check<'_>,
) -> Result<SwitchData, CoreError> {
    platform::switch_intent(paths, check)
}

pub fn recover(paths: &Paths) -> Result<RecoverData, CoreError> {
    platform::recover(paths)
}

/// Recovery explicitly bound to the same locally reviewed journal/fence
/// generation. A changed binding cannot dispatch unreviewed recovery.
pub fn recover_reviewed(paths: &Paths, binding: &str) -> Result<RecoverData, CoreError> {
    platform::recover_reviewed(paths, binding)
}

pub fn service(
    paths: &Paths,
    action: ServiceAction,
    lines: Option<usize>,
) -> Result<ServiceData, CoreError> {
    platform::service(paths, action, lines)
}

pub fn process_health(paths: &Paths) -> Vec<ProcessHealth> {
    platform::process_health(paths)
}

pub(crate) fn health() -> (Vec<ProcessHealth>, Option<acct_protocol::ServiceHealth>) {
    platform::health()
}

/// C2 observes a complete process inventory or returns no process rows.
pub(crate) fn health_independent() -> (Vec<ProcessHealth>, Option<acct_protocol::ServiceHealth>) {
    #[cfg(unix)]
    {
        linux::health_independent()
    }
    #[cfg(windows)]
    {
        windows::health_independent()
    }
}
pub(crate) const TX_FILE: &str = "agy-transaction.json";
const TX_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgyTxPhase {
    Stopping,
    Writing,
    Starting,
}

impl AgyTxPhase {
    fn as_str(self) -> &'static str {
        match self {
            Self::Stopping => "stopping",
            Self::Writing => "writing",
            Self::Starting => "starting",
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct AgyTransactionRecord {
    pub version: u32,
    pub platform: String,
    pub phase: AgyTxPhase,
    pub recovery_required: bool,
    pub payload_b64: String,
}

/// One owned app-storage key as the journal saw it. `Absent` and
/// `Present(Value::Null)` stay distinct: an explicit JSON `null` is a value the
/// switch wrote, so recovery must put it back instead of deleting the key.
///
/// The tagged form is the only shape this type decodes, and the journal's
/// `app_storage_tagged` flag decides whether a journal used it. Journals from the
/// intermediate key-level format recorded bare JSON values, so their values are
/// read as literals by `AgyTransactionPayload` instead of being guessed from
/// their shape here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
pub enum SavedAppStorageValue {
    Absent,
    Present(Value),
}

impl SavedAppStorageValue {
    fn from_option(value: Option<Value>) -> Self {
        value.map_or(Self::Absent, Self::Present)
    }
}

pub struct AgyTransactionPayload {
    pub was_running: bool,
    pub target_credential_id: String,
    pub old_file_existed: bool,
    pub original_token_b64: Option<String>,
    pub original_jetski_b64: Option<String>,
    pub original_cred_b64: Option<String>,
    /// Journals written by older versions snapshot the whole file; new journals
    /// record only the two onboarding keys the switch owns.
    pub original_app_storage_b64: Option<String>,
    /// Whether the switch changed AGY app storage at all.
    pub app_storage_existed: bool,
    /// The exact JSON value each owned key held before the switch, or `Absent`
    /// when the file existed without it. `None` marks a journal that predates
    /// this field.
    pub app_storage_prev_username: Option<SavedAppStorageValue>,
    pub app_storage_prev_gcp_tos: Option<SavedAppStorageValue>,
    /// What the switch left in each owned key, so recovery never clobbers a value
    /// AGY or the user changed afterwards: `Absent` when the switch did not write
    /// the key, `None` for journals written before this field existed.
    pub app_storage_written_username: Option<SavedAppStorageValue>,
    pub app_storage_written_gcp_tos: Option<SavedAppStorageValue>,
    pub settings_route: Option<SettingsRouteRecord>,
    pub previous_active: Option<slots::ActiveAgyRecord>,
    pub interrupted_pids: Vec<u32>,
}

/// Serialized shape of `AgyTransactionPayload`: the tagged form plus the format
/// flag that tells a reader how to decode the owned keys.
#[derive(Serialize)]
struct AgyTransactionPayloadWire<'a> {
    was_running: bool,
    target_credential_id: &'a str,
    old_file_existed: bool,
    original_token_b64: Option<&'a str>,
    original_jetski_b64: Option<&'a str>,
    original_cred_b64: Option<&'a str>,
    original_app_storage_b64: Option<&'a str>,
    app_storage_existed: bool,
    /// Journal-level format discriminator: every journal this version writes
    /// stores the owned keys in the tagged form.
    app_storage_tagged: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    app_storage_prev_username: Option<&'a SavedAppStorageValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    app_storage_prev_gcp_tos: Option<&'a SavedAppStorageValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    app_storage_written_username: Option<&'a SavedAppStorageValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    app_storage_written_gcp_tos: Option<&'a SavedAppStorageValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    settings_route: Option<&'a SettingsRouteRecord>,
    previous_active: Option<&'a slots::ActiveAgyRecord>,
    interrupted_pids: &'a [u32],
}

impl Serialize for AgyTransactionPayload {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        AgyTransactionPayloadWire {
            was_running: self.was_running,
            target_credential_id: &self.target_credential_id,
            old_file_existed: self.old_file_existed,
            original_token_b64: self.original_token_b64.as_deref(),
            original_jetski_b64: self.original_jetski_b64.as_deref(),
            original_cred_b64: self.original_cred_b64.as_deref(),
            original_app_storage_b64: self.original_app_storage_b64.as_deref(),
            app_storage_existed: self.app_storage_existed,
            app_storage_tagged: true,
            app_storage_prev_username: self.app_storage_prev_username.as_ref(),
            app_storage_prev_gcp_tos: self.app_storage_prev_gcp_tos.as_ref(),
            app_storage_written_username: self.app_storage_written_username.as_ref(),
            app_storage_written_gcp_tos: self.app_storage_written_gcp_tos.as_ref(),
            settings_route: self.settings_route.as_ref(),
            previous_active: self.previous_active.as_ref(),
            interrupted_pids: &self.interrupted_pids,
        }
        .serialize(serializer)
    }
}

/// Raw journal shape: the owned keys keep their literal JSON value so the
/// journal-level `app_storage_tagged` flag, not the value's shape, decides how
/// they decode.
#[derive(Deserialize)]
struct RawAgyTransactionPayload {
    was_running: bool,
    target_credential_id: String,
    old_file_existed: bool,
    original_token_b64: Option<String>,
    original_jetski_b64: Option<String>,
    original_cred_b64: Option<String>,
    #[serde(default)]
    original_app_storage_b64: Option<String>,
    #[serde(default)]
    app_storage_existed: bool,
    /// Absent in intermediate key-level journals, which recorded bare values, and
    /// in tagged journals written before the flag existed (see
    /// `is_tagged_written_tos`).
    #[serde(default)]
    app_storage_tagged: bool,
    #[serde(default, deserialize_with = "deserialize_present_json")]
    app_storage_prev_username: Option<Value>,
    #[serde(default, deserialize_with = "deserialize_present_json")]
    app_storage_prev_gcp_tos: Option<Value>,
    #[serde(default, deserialize_with = "deserialize_present_json")]
    app_storage_written_username: Option<Value>,
    #[serde(default, deserialize_with = "deserialize_present_json")]
    app_storage_written_gcp_tos: Option<Value>,
    #[serde(default)]
    settings_route: Option<SettingsRouteRecord>,
    previous_active: Option<slots::ActiveAgyRecord>,
    interrupted_pids: Vec<u32>,
}

impl<'de> Deserialize<'de> for AgyTransactionPayload {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawAgyTransactionPayload::deserialize(deserializer)?;
        // The tagged form existed before `app_storage_tagged` did, so a journal
        // without the flag may still be tagged.
        let tagged = raw.app_storage_tagged
            || is_tagged_written_tos(raw.app_storage_written_gcp_tos.as_ref());
        let key = |value: Option<Value>| {
            decode_journal_key(value, tagged).map_err(serde::de::Error::custom)
        };
        Ok(Self {
            was_running: raw.was_running,
            target_credential_id: raw.target_credential_id,
            old_file_existed: raw.old_file_existed,
            original_token_b64: raw.original_token_b64,
            original_jetski_b64: raw.original_jetski_b64,
            original_cred_b64: raw.original_cred_b64,
            original_app_storage_b64: raw.original_app_storage_b64,
            app_storage_existed: raw.app_storage_existed,
            app_storage_prev_username: key(raw.app_storage_prev_username)?,
            app_storage_prev_gcp_tos: key(raw.app_storage_prev_gcp_tos)?,
            app_storage_written_username: key(raw.app_storage_written_username)?,
            app_storage_written_gcp_tos: key(raw.app_storage_written_gcp_tos)?,
            settings_route: raw.settings_route,
            previous_active: raw.previous_active,
            interrupted_pids: raw.interrupted_pids,
        })
    }
}

/// Keep a journaled key distinct from a missing one: a field that is present but
/// JSON `null` becomes `Some(Value::Null)`, which plain `Option<Value>` would
/// collapse into `None`.
fn deserialize_present_json<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
}

/// Whether the journal already stored `app_storage_written_gcp_tos` in the tagged
/// form, which identifies a tagged journal written before `app_storage_tagged`
/// existed.
///
/// The switch only ever writes `"true"` or `"false"` to that key, so an
/// intermediate bare journal records a bare string (or an absent key), while a
/// preceding tagged journal records `{"state":"present","value":"true"|"false"}`.
fn is_tagged_written_tos(raw: Option<&Value>) -> bool {
    raw.is_some_and(|value| serde_json::from_value::<SavedAppStorageValue>(value.clone()).is_ok())
}

/// Decode one journaled key against the journal-level format flag.
fn decode_journal_key(
    raw: Option<Value>,
    tagged: bool,
) -> Result<Option<SavedAppStorageValue>, serde_json::Error> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if tagged {
        return serde_json::from_value(raw).map(Some);
    }
    // An intermediate key-level journal recorded the bare JSON value, where a
    // bare `null` meant the key was absent. A literal value that merely looks
    // like the tagged form stays a value.
    Ok(Some(if raw.is_null() {
        SavedAppStorageValue::Absent
    } else {
        SavedAppStorageValue::Present(raw)
    }))
}

pub(crate) const APP_STORAGE_USERNAME: &str = "agy.onboarding.lastLoginUsername";
pub(crate) const APP_STORAGE_GCP_TOS: &str = "agy.onboarding.lastLoginIsGcpTos";

/// A validated snapshot of AGY's desktop onboarding state.
pub(crate) struct AppStorage {
    path: PathBuf,
    state: Map<String, Value>,
}

/// Read AGY app storage before a switch changes it. A corrupt file is reported,
/// never overwritten.
pub(crate) fn read_app_storage(paths: &Paths) -> Result<Option<AppStorage>, CoreError> {
    let Some(path) = paths.agy_app_storage_path() else {
        return Ok(None);
    };
    reject_reparse_or_symlink(&path)?;
    let Some(original) = read_bytes(&path, true)? else {
        return Ok(None);
    };
    let state = match serde_json::from_slice::<Value>(&original) {
        Ok(Value::Object(state)) => state,
        _ => {
            return Err(CoreError::InvalidConfig(format!(
                "AGY app storage at {} is not a JSON object. Correct or remove it and retry",
                path.display()
            )))
        }
    };
    Ok(Some(AppStorage { path, state }))
}

/// The pending rewrite of AGY's two onboarding keys.
pub(crate) struct AppStorageUpdate {
    path: PathBuf,
    bytes: Vec<u8>,
    previous_username: Option<Value>,
    previous_gcp_tos: Option<Value>,
    written_username: Option<Value>,
    written_gcp_tos: Option<Value>,
}

impl AppStorageUpdate {
    /// Journal the pre-switch values so recovery restores only the keys the switch owns.
    pub(crate) fn record(&self, payload: &mut AgyTransactionPayload) {
        payload.app_storage_existed = true;
        payload.app_storage_prev_username = Some(SavedAppStorageValue::from_option(
            self.previous_username.clone(),
        ));
        payload.app_storage_prev_gcp_tos = Some(SavedAppStorageValue::from_option(
            self.previous_gcp_tos.clone(),
        ));
        payload.app_storage_written_username = Some(SavedAppStorageValue::from_option(
            self.written_username.clone(),
        ));
        payload.app_storage_written_gcp_tos = Some(SavedAppStorageValue::from_option(
            self.written_gcp_tos.clone(),
        ));
    }

    pub(crate) fn write(&self) -> Result<(), CoreError> {
        atomic_write(&self.path, &self.bytes)
    }
}

/// Keep AGY's onboarding state aligned with the credential that is now live by
/// re-reading the latest file and merging only the two keys the switch owns.
pub(crate) fn prepare_app_storage(
    paths: &Paths,
    token: &slots::AgyOAuthTokenFile,
) -> Result<Option<AppStorageUpdate>, CoreError> {
    let Some(storage) = read_app_storage(paths)? else {
        return Ok(None);
    };
    let previous_username = storage.state.get(APP_STORAGE_USERNAME).cloned();
    let previous_gcp_tos = storage.state.get(APP_STORAGE_GCP_TOS).cloned();
    let mut state = storage.state;
    let written_username = (!token.id_token_email.trim().is_empty())
        .then(|| Value::String(token.id_token_email.clone()));
    if let Some(username) = &written_username {
        state.insert(APP_STORAGE_USERNAME.into(), username.clone());
    }
    let tos = if token.is_business() { "true" } else { "false" };
    let written_gcp_tos = Value::String(tos.into());
    state.insert(APP_STORAGE_GCP_TOS.into(), written_gcp_tos.clone());
    Ok(Some(AppStorageUpdate {
        path: storage.path,
        bytes: encode_json(&state)?,
        previous_username,
        previous_gcp_tos,
        written_username,
        written_gcp_tos: Some(written_gcp_tos),
    }))
}

pub(crate) fn restore_app_storage(
    paths: &Paths,
    payload: &AgyTransactionPayload,
) -> Result<(), CoreError> {
    if !payload.app_storage_existed {
        return Ok(());
    }
    // Journals written by older versions only carry a whole-file snapshot.
    if let Some(snapshot) = payload.original_app_storage_b64.as_deref() {
        return restore_app_storage_snapshot(paths, snapshot);
    }
    let path = app_storage_recovery_path(paths)?;
    reject_reparse_or_symlink(&path)?;
    let Some(mut state) = latest_app_storage(&path)? else {
        // AGY removed the file after the switch wrote it; recreating a file with
        // only the two onboarding keys would lose everything else it held.
        return Ok(());
    };
    // Restore only the owned keys so unrelated settings AGY changed stay intact.
    restore_app_storage_key(
        &mut state,
        APP_STORAGE_USERNAME,
        &payload.app_storage_prev_username,
        &payload.app_storage_written_username,
    );
    restore_app_storage_key(
        &mut state,
        APP_STORAGE_GCP_TOS,
        &payload.app_storage_prev_gcp_tos,
        &payload.app_storage_written_gcp_tos,
    );
    atomic_write(&path, &encode_json(&state)?)
}

/// Undo one owned write unless AGY or the user replaced the value afterwards.
fn restore_app_storage_key(
    state: &mut Map<String, Value>,
    key: &str,
    previous: &Option<SavedAppStorageValue>,
    written: &Option<SavedAppStorageValue>,
) {
    let Some(previous) = previous else {
        return;
    };
    match written {
        // The switch never wrote this key, so recovery has nothing to undo.
        Some(SavedAppStorageValue::Absent) => return,
        // Only undo a write that is still exactly what the switch left behind.
        Some(SavedAppStorageValue::Present(written)) if state.get(key) != Some(written) => return,
        // Journals from older versions did not record the written value.
        _ => {}
    }
    match previous {
        SavedAppStorageValue::Present(value) => {
            state.insert(key.into(), value.clone());
        }
        SavedAppStorageValue::Absent => {
            state.remove(key);
        }
    }
}

/// The latest settings object on disk. A malformed file fails recovery instead of
/// being overwritten, and a missing file reports `None`.
fn latest_app_storage(path: &Path) -> Result<Option<Map<String, Value>>, CoreError> {
    let Some(bytes) = read_bytes(path, true)? else {
        return Ok(None);
    };
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(state)) => Ok(Some(state)),
        _ => Err(CoreError::RecoveryRequired(
            "AGY app storage is corrupt or not a JSON object during recovery".into(),
        )),
    }
}

/// Restore a whole-file snapshot from a legacy journal. The live file gets the
/// same safeguards as the key-level path: recovery never recreates a file AGY
/// removed and never overwrites one it can no longer parse.
fn restore_app_storage_snapshot(paths: &Paths, snapshot: &str) -> Result<(), CoreError> {
    let bytes = STANDARD.decode(snapshot).map_err(|_| {
        CoreError::RecoveryRequired(
            "Invalid AGY app storage backup in the transaction journal".into(),
        )
    })?;
    let state = match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(state)) => state,
        _ => {
            return Err(CoreError::RecoveryRequired(
                "The AGY app storage backup in the transaction journal is not a JSON object".into(),
            ))
        }
    };
    let path = app_storage_recovery_path(paths)?;
    reject_reparse_or_symlink(&path)?;
    if latest_app_storage(&path)?.is_none() {
        // AGY removed the file after the switch wrote it; the snapshot would
        // bring back only the state the switch captured, not what AGY dropped.
        return Ok(());
    }
    atomic_write(&path, &encode_json(&state)?)
}

fn app_storage_recovery_path(paths: &Paths) -> Result<PathBuf, CoreError> {
    paths.agy_app_storage_path().ok_or_else(|| {
        CoreError::RecoveryRequired("The AGY app storage path is unavailable for recovery".into())
    })
}

impl AgyTransactionRecord {
    pub fn payload(&self, crypto: &dyn VaultCrypto) -> Result<AgyTransactionPayload, CoreError> {
        self.payload_as(crypto)
    }

    pub(super) fn payload_as<T: serde::de::DeserializeOwned>(
        &self,
        crypto: &dyn VaultCrypto,
    ) -> Result<T, CoreError> {
        let encrypted = STANDARD
            .decode(&self.payload_b64)
            .map_err(|_| CoreError::RecoveryRequired("Invalid AGY transaction payload".into()))?;
        decode_json(&crypto.decrypt(&encrypted)?, "AGY transaction payload")
    }
}

pub fn has_pending_tx(data_dir: &Path) -> Result<bool, CoreError> {
    let path = data_dir.join(TX_FILE);
    reject_reparse_or_symlink(&path)?;
    match fs::metadata(&path) {
        Ok(metadata) if metadata.is_file() => Ok(true),
        Ok(_) => Err(CoreError::RecoveryRequired(
            "Invalid AGY transaction journal".into(),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub fn require_tx_clear(data_dir: &Path) -> Result<(), CoreError> {
    if has_pending_tx(data_dir)? {
        return Err(CoreError::RecoveryRequired(
            "Recover the pending AGY transaction before making changes".into(),
        ));
    }
    Ok(())
}

pub fn read_tx(data_dir: &Path) -> Result<Option<AgyTransactionRecord>, CoreError> {
    let Some(bytes) = read_bytes(&data_dir.join(TX_FILE), true)? else {
        return Ok(None);
    };
    let record: AgyTransactionRecord = decode_json(&bytes, "AGY transaction journal")?;
    validate_tx_header(record.version, &record.platform)?;
    Ok(Some(record))
}

pub fn read_tx_summary(data_dir: &Path) -> Result<Option<(String, bool)>, CoreError> {
    #[derive(Deserialize)]
    struct Header {
        version: u32,
        platform: String,
        phase: AgyTxPhase,
        recovery_required: bool,
    }
    let Some(bytes) = read_bytes(&data_dir.join(TX_FILE), true)? else {
        return Ok(None);
    };
    let header: Header = decode_json(&bytes, "AGY transaction header")?;
    validate_tx_header(header.version, &header.platform)?;
    Ok(Some((
        header.phase.as_str().into(),
        header.recovery_required,
    )))
}

fn validate_tx_header(version: u32, platform: &str) -> Result<(), CoreError> {
    if version != TX_VERSION || !valid_platform(platform) {
        return Err(CoreError::RecoveryRequired(
            "Unsupported AGY transaction journal".into(),
        ));
    }
    Ok(())
}

fn valid_platform(platform: &str) -> bool {
    matches!(
        platform,
        "linux"
            | "linux-unified"
            | "linux-settings-v1-legacy"
            | "linux-settings-v1-unified"
            | "windows"
            | "windows-unified-file"
            | "windows-unified-keyring"
            | "windows-unified-file-repair"
            | "windows-unified-file-only-repair"
            | "windows-unified-keyring-guarded"
            | "windows-unified-file-guarded"
            | "windows-unified-file-only-guarded"
    )
}

/// The caller holds the operation lock while changing the journal.
pub fn save_tx(
    data_dir: &Path,
    crypto: &dyn VaultCrypto,
    platform: &str,
    phase: AgyTxPhase,
    payload: &AgyTransactionPayload,
) -> Result<(), CoreError> {
    if matches!(
        platform,
        "linux-settings-v1-legacy" | "linux-settings-v1-unified"
    ) != payload.settings_route.is_some()
    {
        return Err(CoreError::RecoveryRequired("The AGY billing settings journal header does not match its owned-key transaction. Preserve the original journal".into()));
    }
    save_tx_payload(data_dir, crypto, platform, phase, payload)
}

pub(super) fn save_tx_payload<T: Serialize>(
    data_dir: &Path,
    crypto: &dyn VaultCrypto,
    platform: &str,
    phase: AgyTxPhase,
    payload: &T,
) -> Result<(), CoreError> {
    if !valid_platform(platform) {
        return Err(CoreError::InvalidArgs(
            "Invalid AGY transaction platform".into(),
        ));
    }
    let record = AgyTransactionRecord {
        version: TX_VERSION,
        platform: platform.into(),
        phase,
        recovery_required: false,
        payload_b64: STANDARD.encode(crypto.encrypt(&encode_json(payload)?)?),
    };
    atomic_write(&data_dir.join(TX_FILE), &encode_json(&record)?)
}

pub fn mark_tx_recovery_required(data_dir: &Path) -> Result<(), CoreError> {
    let mut record = read_tx(data_dir)?
        .ok_or_else(|| CoreError::RecoveryRequired("AGY transaction journal is missing".into()))?;
    record.recovery_required = true;
    atomic_write(&data_dir.join(TX_FILE), &encode_json(&record)?)
}

pub fn remove_tx(data_dir: &Path) -> Result<(), CoreError> {
    match remove_file(&data_dir.join(TX_FILE)) {
        Err(CoreError::Io(error)) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestCrypto;

    impl VaultCrypto for TestCrypto {
        fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>, CoreError> {
            Ok(data.iter().map(|byte| byte ^ 0xA5).collect())
        }

        fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, CoreError> {
            self.encrypt(data)
        }
    }

    #[test]
    fn journal_summary_reads_phases_and_recovery_without_decoding_payload() {
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let data = dir.path();
        assert!(!has_pending_tx(data).unwrap());
        assert_eq!(read_tx_summary(data).unwrap(), None);
        let payload = AgyTransactionPayload {
            was_running: true,
            target_credential_id: slots::new_credential_id(),
            old_file_existed: true,
            original_token_b64: Some("c25hcHNob3Q=".into()),
            original_jetski_b64: None,
            original_cred_b64: None,
            original_app_storage_b64: Some("e30=".into()),
            app_storage_existed: true,
            app_storage_prev_username: Some(SavedAppStorageValue::Present(Value::from(
                "old@example.test",
            ))),
            app_storage_prev_gcp_tos: Some(SavedAppStorageValue::Absent),
            app_storage_written_username: Some(SavedAppStorageValue::Present(Value::from(
                "new@example.test",
            ))),
            app_storage_written_gcp_tos: Some(SavedAppStorageValue::Present(Value::from("false"))),
            settings_route: None,
            previous_active: None,
            interrupted_pids: vec![42],
        };
        let _lock = crate::vault::OperationLock::acquire(data).unwrap();
        for (phase, name) in [
            (AgyTxPhase::Stopping, "stopping"),
            (AgyTxPhase::Writing, "writing"),
            (AgyTxPhase::Starting, "starting"),
        ] {
            save_tx(data, &TestCrypto, "linux", phase, &payload).unwrap();
            assert_eq!(read_tx_summary(data).unwrap(), Some((name.into(), false)));
        }
        let record = read_tx(data).unwrap().unwrap();
        assert!(!record.payload_b64.contains("c25hcHNob3Q="));
        assert_eq!(record.payload(&TestCrypto).unwrap().interrupted_pids, [42]);
        assert!(matches!(
            require_tx_clear(data),
            Err(CoreError::RecoveryRequired(_))
        ));
        mark_tx_recovery_required(data).unwrap();
        let marked = read_tx(data).unwrap().unwrap();
        assert_eq!(marked.payload_b64, record.payload_b64);
        assert_eq!(
            read_tx_summary(data).unwrap(),
            Some(("starting".into(), true))
        );

        let unreadable = AgyTransactionRecord {
            payload_b64: "!".into(),
            ..marked
        };
        atomic_write(&data.join(TX_FILE), &encode_json(&unreadable).unwrap()).unwrap();
        assert_eq!(
            read_tx_summary(data).unwrap(),
            Some(("starting".into(), true))
        );
        assert!(read_tx(data)
            .unwrap()
            .unwrap()
            .payload(&TestCrypto)
            .is_err());
        remove_tx(data).unwrap();
        assert!(!has_pending_tx(data).unwrap());
    }

    #[test]
    fn journal_round_trips_the_owned_app_storage_keys() {
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let data = dir.path();
        let present = |value: Value| Some(SavedAppStorageValue::Present(value));
        let absent = || Some(SavedAppStorageValue::Absent);
        for (username, gcp_tos, written_username, written_gcp_tos) in [
            (
                present(Value::from("old@example.test")),
                absent(),
                present(Value::from("new@example.test")),
                present(Value::from("true")),
            ),
            // An explicit JSON `null` is a value, not an absent key.
            (
                present(Value::Null),
                absent(),
                present(Value::Null),
                present(Value::Null),
            ),
            (absent(), present(Value::from("true")), absent(), absent()),
            (None, None, None, None),
        ] {
            let payload = AgyTransactionPayload {
                was_running: false,
                target_credential_id: slots::new_credential_id(),
                old_file_existed: false,
                original_token_b64: None,
                original_jetski_b64: None,
                original_cred_b64: None,
                original_app_storage_b64: None,
                app_storage_existed: username.is_some() || gcp_tos.is_some(),
                app_storage_prev_username: username.clone(),
                app_storage_prev_gcp_tos: gcp_tos.clone(),
                app_storage_written_username: written_username.clone(),
                app_storage_written_gcp_tos: written_gcp_tos.clone(),
                settings_route: None,
                previous_active: None,
                interrupted_pids: vec![],
            };
            let _lock = crate::vault::OperationLock::acquire(data).unwrap();
            save_tx(data, &TestCrypto, "linux", AgyTxPhase::Writing, &payload).unwrap();
            let restored = read_tx(data)
                .unwrap()
                .unwrap()
                .payload(&TestCrypto)
                .unwrap();
            assert_eq!(restored.app_storage_prev_username, username);
            assert_eq!(restored.app_storage_prev_gcp_tos, gcp_tos);
            assert_eq!(restored.app_storage_written_username, written_username);
            assert_eq!(restored.app_storage_written_gcp_tos, written_gcp_tos);
        }
    }

    #[cfg(unix)]
    #[test]
    fn journal_rejects_symlinks_even_if_the_target_does_not_exist() {
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        std::os::unix::fs::symlink("nonexistent.json", dir.path().join(TX_FILE)).unwrap();
        assert!(has_pending_tx(dir.path()).is_err());
        assert!(read_tx_summary(dir.path()).is_err());
        assert!(remove_tx(dir.path()).is_err());
    }

    fn empty_payload() -> AgyTransactionPayload {
        AgyTransactionPayload {
            was_running: false,
            target_credential_id: slots::new_credential_id(),
            old_file_existed: false,
            original_token_b64: None,
            original_jetski_b64: None,
            original_cred_b64: None,
            original_app_storage_b64: None,
            app_storage_existed: false,
            app_storage_prev_username: None,
            app_storage_prev_gcp_tos: None,
            app_storage_written_username: None,
            app_storage_written_gcp_tos: None,
            settings_route: None,
            previous_active: None,
            interrupted_pids: vec![],
        }
    }

    fn storage_fixture(contents: &[u8]) -> (tempfile::TempDir, Paths, PathBuf) {
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let path = dir.path().join("Antigravity/app_storage.json");
        atomic_write(&path, contents).unwrap();
        let paths = Paths::from_dirs(dir.path().join("home"), dir.path().join("data"), None, None)
            .with_agy_app_storage(Some(path.clone()));
        (dir, paths, path)
    }

    fn storage_token(email: &str, business: bool) -> slots::AgyOAuthTokenFile {
        slots::parse_cli_token(
            &encode_json(&serde_json::json!({
                "auth_method": if business { "business" } else { "consumer" },
                "id_token_email": email,
                "token": { "refresh_token": "refresh" },
            }))
            .unwrap(),
        )
        .unwrap()
    }

    /// Journal the switch's write and apply it, as a real switch does.
    fn switch_app_storage(
        paths: &Paths,
        token: &slots::AgyOAuthTokenFile,
    ) -> AgyTransactionPayload {
        let update = prepare_app_storage(paths, token).unwrap().unwrap();
        let mut payload = empty_payload();
        update.record(&mut payload);
        update.write().unwrap();
        payload
    }

    fn storage_state(path: &Path) -> Value {
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn gcp_sets_the_same_onboarding_flag_as_business() {
        let (_dir, paths, path) = storage_fixture(b"{}");
        let mut token = storage_token("test@example.test", false);
        token.auth_method = Some(slots::AuthMethod::Gcp);
        switch_app_storage(&paths, &token);
        assert_eq!(
            storage_state(&path)["agy.onboarding.lastLoginIsGcpTos"],
            "true"
        );
    }

    #[test]
    fn recovery_restores_exact_non_string_values() {
        let (_dir, paths, path) = storage_fixture(
            br#"{"agy.onboarding.lastLoginUsername":42,"agy.onboarding.lastLoginIsGcpTos":{"nested":[1,2]}}"#,
        );
        let payload = switch_app_storage(&paths, &storage_token("test@example.test", false));
        assert_eq!(
            storage_state(&path),
            serde_json::json!({
                "agy.onboarding.lastLoginUsername": "test@example.test",
                "agy.onboarding.lastLoginIsGcpTos": "false",
            })
        );
        restore_app_storage(&paths, &payload).unwrap();
        assert_eq!(
            storage_state(&path),
            serde_json::json!({
                "agy.onboarding.lastLoginUsername": 42,
                "agy.onboarding.lastLoginIsGcpTos": {"nested": [1, 2]},
            })
        );
    }

    #[test]
    fn recovery_refuses_to_overwrite_corrupt_app_storage() {
        let (_dir, paths, path) = storage_fixture(br#"{"telemetry":{"enabled":true}}"#);
        let payload = switch_app_storage(&paths, &storage_token("test@example.test", true));
        for corrupt in [b"not json".as_slice(), b"[]".as_slice(), b"\"text\""] {
            fs::write(&path, corrupt).unwrap();
            let error = restore_app_storage(&paths, &payload).unwrap_err();
            assert!(matches!(error, CoreError::RecoveryRequired(_)), "{error}");
            assert_eq!(fs::read(&path).unwrap(), corrupt);
        }
    }

    #[test]
    fn recovery_keeps_values_changed_after_the_switch_wrote_the_keys() {
        let (_dir, paths, path) = storage_fixture(
            br#"{"telemetry":{"enabled":true},
                 "agy.onboarding.lastLoginUsername":"old@example.test",
                 "agy.onboarding.lastLoginIsGcpTos":"false"}"#,
        );
        let payload = switch_app_storage(&paths, &storage_token("test@example.test", true));
        // AGY and the user keep changing the file while the switch is pending.
        let mut state: Map<String, Value> =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        state.insert("telemetry".into(), serde_json::json!({"enabled": false}));
        state.insert(
            APP_STORAGE_USERNAME.into(),
            Value::from("user@example.test"),
        );
        atomic_write(&path, &encode_json(&state).unwrap()).unwrap();
        restore_app_storage(&paths, &payload).unwrap();
        let restored = storage_state(&path);
        assert_eq!(restored["telemetry"], serde_json::json!({"enabled": false}));
        // The switch owns the GCP flag but no longer the username.
        assert_eq!(restored[APP_STORAGE_GCP_TOS], "false");
        assert_eq!(restored[APP_STORAGE_USERNAME], "user@example.test");
    }

    #[test]
    fn recovery_does_not_recreate_a_removed_app_storage_file() {
        let (_dir, paths, path) = storage_fixture(br#"{"telemetry":{"enabled":true}}"#);
        let payload = switch_app_storage(&paths, &storage_token("test@example.test", true));
        fs::remove_file(&path).unwrap();
        restore_app_storage(&paths, &payload).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn legacy_journals_without_the_written_value_restore_unconditionally() {
        let (_dir, paths, path) =
            storage_fixture(br#"{"agy.onboarding.lastLoginUsername":"old@example.test"}"#);
        let mut payload = switch_app_storage(&paths, &storage_token("test@example.test", true));
        payload.app_storage_written_username = None;
        payload.app_storage_written_gcp_tos = None;
        let mut state: Map<String, Value> =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        state.insert(
            APP_STORAGE_USERNAME.into(),
            Value::from("user@example.test"),
        );
        atomic_write(&path, &encode_json(&state).unwrap()).unwrap();
        restore_app_storage(&paths, &payload).unwrap();
        assert_eq!(
            storage_state(&path),
            serde_json::json!({"agy.onboarding.lastLoginUsername": "old@example.test"})
        );
    }

    #[test]
    fn recovery_restores_an_explicit_null_instead_of_removing_the_key() {
        let (_dir, paths, path) = storage_fixture(br#"{"agy.onboarding.lastLoginUsername":null}"#);
        let payload = switch_app_storage(&paths, &storage_token("test@example.test", true));
        assert_eq!(
            storage_state(&path).get(APP_STORAGE_USERNAME),
            Some(&Value::from("test@example.test"))
        );
        restore_app_storage(&paths, &payload).unwrap();
        let restored = storage_state(&path);
        // `null` was the pre-switch value, so the key comes back as `null`.
        assert_eq!(restored.get(APP_STORAGE_USERNAME), Some(&Value::Null));
        // The GCP flag was absent before the switch, so recovery removes it.
        assert_eq!(restored.get(APP_STORAGE_GCP_TOS), None);
    }

    #[test]
    fn saved_app_storage_value_round_trips_the_tagged_form() {
        let decode = |raw: &str| serde_json::from_str::<SavedAppStorageValue>(raw);
        assert_eq!(
            decode(r#"{"state":"absent"}"#).unwrap(),
            SavedAppStorageValue::Absent
        );
        assert_eq!(
            decode(r#"{"state":"present","value":null}"#).unwrap(),
            SavedAppStorageValue::Present(Value::Null)
        );
        // A tag-shaped value is a value of its own, not a state.
        assert_eq!(
            decode(r#"{"state":"present","value":{"state":"absent"}}"#).unwrap(),
            SavedAppStorageValue::Present(serde_json::json!({"state": "absent"}))
        );
        // Bare values only exist in intermediate journals, which carry the
        // journal-level discriminator instead of relying on this type.
        assert!(decode(r#""legacy@example.com""#).is_err());
        assert!(decode("null").is_err());
        // Writing always emits the tagged form, so an explicit null survives.
        assert_eq!(
            serde_json::to_value(SavedAppStorageValue::Present(Value::Null)).unwrap(),
            serde_json::json!({"state": "present", "value": null})
        );
        assert_eq!(
            serde_json::to_value(SavedAppStorageValue::Absent).unwrap(),
            serde_json::json!({"state": "absent"})
        );
    }

    #[test]
    fn legacy_key_level_journal_restores_bare_values() {
        let (_dir, paths, path) = storage_fixture(
            br#"{"telemetry":{"enabled":true},
                 "agy.onboarding.lastLoginUsername":"switched@example.test",
                 "agy.onboarding.lastLoginIsGcpTos":"true"}"#,
        );
        // An intermediate key-level journal: bare JSON values per owned key and a
        // bare `null` for the key the file did not have.
        let payload: AgyTransactionPayload = serde_json::from_str(
            r#"{
                "was_running": true,
                "target_credential_id": "cred-legacy",
                "old_file_existed": true,
                "original_token_b64": null,
                "original_jetski_b64": null,
                "original_cred_b64": null,
                "app_storage_existed": true,
                "app_storage_prev_username": "legacy@example.com",
                "app_storage_prev_gcp_tos": null,
                "app_storage_written_username": "switched@example.test",
                "app_storage_written_gcp_tos": "true",
                "previous_active": null,
                "interrupted_pids": []
            }"#,
        )
        .unwrap();
        assert_eq!(
            payload.app_storage_prev_username,
            Some(SavedAppStorageValue::Present(Value::from(
                "legacy@example.com"
            )))
        );
        assert_eq!(
            payload.app_storage_prev_gcp_tos,
            Some(SavedAppStorageValue::Absent)
        );
        restore_app_storage(&paths, &payload).unwrap();
        assert_eq!(
            storage_state(&path),
            serde_json::json!({
                "telemetry": {"enabled": true},
                "agy.onboarding.lastLoginUsername": "legacy@example.com",
            })
        );
        // Re-encoding a decoded journal upgrades it to the tagged form.
        let reencoded: Value = serde_json::from_slice(&encode_json(&payload).unwrap()).unwrap();
        assert_eq!(reencoded["app_storage_tagged"], Value::Bool(true));
        assert_eq!(
            reencoded["app_storage_prev_username"],
            serde_json::json!({"state": "present", "value": "legacy@example.com"})
        );
        assert_eq!(
            reencoded["app_storage_prev_gcp_tos"],
            serde_json::json!({"state": "absent"})
        );
    }

    /// A tag-shaped literal value in an intermediate journal is the value the key
    /// held, so recovery restores it instead of treating it as a state.
    #[test]
    fn legacy_key_level_journal_keeps_tag_shaped_values_literal() {
        let (_dir, paths, path) = storage_fixture(
            br#"{"agy.onboarding.lastLoginUsername":"switched@example.test",
                 "agy.onboarding.lastLoginIsGcpTos":"true"}"#,
        );
        let payload: AgyTransactionPayload = serde_json::from_str(
            r#"{
                "was_running": false,
                "target_credential_id": "cred-legacy",
                "old_file_existed": true,
                "original_token_b64": null,
                "original_jetski_b64": null,
                "original_cred_b64": null,
                "app_storage_existed": true,
                "app_storage_prev_username": {"state": "absent"},
                "app_storage_prev_gcp_tos": {"state": "present", "value": "legacy"},
                "app_storage_written_username": "switched@example.test",
                "app_storage_written_gcp_tos": "true",
                "previous_active": null,
                "interrupted_pids": []
            }"#,
        )
        .unwrap();
        let literal = serde_json::json!({"state": "absent"});
        assert_eq!(
            payload.app_storage_prev_username,
            Some(SavedAppStorageValue::Present(literal.clone()))
        );
        restore_app_storage(&paths, &payload).unwrap();
        assert_eq!(
            storage_state(&path),
            serde_json::json!({
                "agy.onboarding.lastLoginUsername": literal,
                "agy.onboarding.lastLoginIsGcpTos": {"state": "present", "value": "legacy"},
            })
        );
        // Re-encoding marks the journal as tagged and keeps the literal value
        // nested inside the tagged form, so a tagged reader sees it again.
        let reencoded: Value = serde_json::from_slice(&encode_json(&payload).unwrap()).unwrap();
        assert_eq!(reencoded["app_storage_tagged"], Value::Bool(true));
        assert_eq!(
            reencoded["app_storage_prev_username"],
            serde_json::json!({"state": "present", "value": {"state": "absent"}})
        );
        let reparsed: AgyTransactionPayload = serde_json::from_value(reencoded).unwrap();
        assert_eq!(
            reparsed.app_storage_prev_username,
            payload.app_storage_prev_username
        );
        assert_eq!(
            reparsed.app_storage_prev_gcp_tos,
            payload.app_storage_prev_gcp_tos
        );
    }

    #[test]
    fn tagged_journal_decodes_tag_shaped_values_as_states() {
        let tagged: AgyTransactionPayload = serde_json::from_str(
            r#"{
                "was_running": false,
                "target_credential_id": "cred-tagged",
                "old_file_existed": true,
                "original_token_b64": null,
                "original_jetski_b64": null,
                "original_cred_b64": null,
                "app_storage_existed": true,
                "app_storage_tagged": true,
                "app_storage_prev_username": {"state": "absent"},
                "app_storage_prev_gcp_tos": {"state": "present", "value": null},
                "app_storage_written_username": {"state": "present", "value": "switched@example.test"},
                "app_storage_written_gcp_tos": {"state": "absent"},
                "previous_active": null,
                "interrupted_pids": []
            }"#,
        )
        .unwrap();
        assert_eq!(
            tagged.app_storage_prev_username,
            Some(SavedAppStorageValue::Absent)
        );
        assert_eq!(
            tagged.app_storage_prev_gcp_tos,
            Some(SavedAppStorageValue::Present(Value::Null))
        );
        assert_eq!(
            tagged.app_storage_written_username,
            Some(SavedAppStorageValue::Present(Value::from(
                "switched@example.test"
            )))
        );
        assert_eq!(
            tagged.app_storage_written_gcp_tos,
            Some(SavedAppStorageValue::Absent)
        );
        // A tagged journal with a value that is not the tagged form is corrupt.
        assert!(serde_json::from_str::<AgyTransactionPayload>(
            r#"{
                "was_running": false,
                "target_credential_id": "cred-tagged",
                "old_file_existed": true,
                "original_token_b64": null,
                "original_jetski_b64": null,
                "original_cred_b64": null,
                "app_storage_existed": true,
                "app_storage_tagged": true,
                "app_storage_prev_username": "legacy@example.com",
                "app_storage_prev_gcp_tos": null,
                "app_storage_written_username": null,
                "app_storage_written_gcp_tos": null,
                "previous_active": null,
                "interrupted_pids": []
            }"#,
        )
        .is_err());
    }

    /// An intermediate bare journal whose literal value looks like the tagged
    /// form must restore that value instead of deleting the key, and a bare
    /// `null` must still mean the key was absent.
    #[test]
    fn bare_intermediate_journal_restores_a_tag_shaped_value_and_removes_an_absent_key() {
        let (_dir, paths, path) = storage_fixture(
            br#"{"agy.onboarding.lastLoginUsername":"switched@example.test",
                 "agy.onboarding.lastLoginIsGcpTos":"false"}"#,
        );
        let payload: AgyTransactionPayload = serde_json::from_str(
            r#"{
                "was_running": false,
                "target_credential_id": "cred-bare",
                "old_file_existed": true,
                "original_token_b64": null,
                "original_jetski_b64": null,
                "original_cred_b64": null,
                "app_storage_existed": true,
                "app_storage_prev_username": {"state": "absent"},
                "app_storage_prev_gcp_tos": null,
                "app_storage_written_username": "switched@example.test",
                "app_storage_written_gcp_tos": "false",
                "previous_active": null,
                "interrupted_pids": []
            }"#,
        )
        .unwrap();
        assert_eq!(
            payload.app_storage_prev_username,
            Some(SavedAppStorageValue::Present(
                serde_json::json!({"state": "absent"})
            ))
        );
        assert_eq!(
            payload.app_storage_prev_gcp_tos,
            Some(SavedAppStorageValue::Absent)
        );
        restore_app_storage(&paths, &payload).unwrap();
        assert_eq!(
            storage_state(&path),
            serde_json::json!({"agy.onboarding.lastLoginUsername": {"state": "absent"}})
        );
    }

    /// A tagged journal written before `app_storage_tagged` existed, and one
    /// written after. The switch only ever writes `"true"`/`"false"` to
    /// `app_storage_written_gcp_tos`, so its tagged form identifies the older
    /// layout.
    fn tagged_journal(tagged_flag: bool) -> Value {
        let mut journal = serde_json::json!({
            "was_running": false,
            "target_credential_id": "cred-tagged",
            "old_file_existed": true,
            "original_token_b64": null,
            "original_jetski_b64": null,
            "original_cred_b64": null,
            "app_storage_existed": true,
            "app_storage_prev_username": {"state": "present", "value": null},
            "app_storage_prev_gcp_tos": {"state": "absent"},
            "app_storage_written_username": {"state": "present", "value": "switched@example.test"},
            "app_storage_written_gcp_tos": {"state": "present", "value": "false"},
            "previous_active": null,
            "interrupted_pids": []
        });
        if tagged_flag {
            journal["app_storage_tagged"] = Value::Bool(true);
        }
        journal
    }

    /// Both tagged layouts decode to the same payload and restore what they
    /// recorded: an explicit `null` comes back as `null`, an absent key is removed.
    fn assert_tagged_journal_restores(tagged_flag: bool) {
        let (_dir, paths, path) = storage_fixture(
            br#"{"agy.onboarding.lastLoginUsername":"switched@example.test",
                 "agy.onboarding.lastLoginIsGcpTos":"false"}"#,
        );
        let payload: AgyTransactionPayload =
            serde_json::from_value(tagged_journal(tagged_flag)).unwrap();
        assert_eq!(
            payload.app_storage_prev_username,
            Some(SavedAppStorageValue::Present(Value::Null))
        );
        assert_eq!(
            payload.app_storage_prev_gcp_tos,
            Some(SavedAppStorageValue::Absent)
        );
        assert_eq!(
            payload.app_storage_written_gcp_tos,
            Some(SavedAppStorageValue::Present(Value::from("false")))
        );
        restore_app_storage(&paths, &payload).unwrap();
        assert_eq!(
            storage_state(&path),
            serde_json::json!({"agy.onboarding.lastLoginUsername": null})
        );
    }

    #[test]
    fn preceding_tagged_journal_without_the_flag_restores_the_recorded_values() {
        assert_tagged_journal_restores(false);
    }

    #[test]
    fn current_tagged_journal_restores_the_recorded_values() {
        assert_tagged_journal_restores(true);
    }

    #[test]
    fn journal_distinguishes_an_absent_key_from_an_explicit_null() {
        let wire = |value: Option<SavedAppStorageValue>| {
            serde_json::from_slice::<Value>(&encode_json(&value).unwrap()).unwrap()
        };
        assert_eq!(
            wire(Some(SavedAppStorageValue::Absent)),
            serde_json::json!({"state": "absent"})
        );
        assert_eq!(
            wire(Some(SavedAppStorageValue::Present(Value::Null))),
            serde_json::json!({"state": "present", "value": null})
        );
        assert_eq!(wire(None), Value::Null);
    }

    fn legacy_snapshot_payload(contents: &[u8]) -> AgyTransactionPayload {
        AgyTransactionPayload {
            original_app_storage_b64: Some(STANDARD.encode(contents)),
            app_storage_existed: true,
            ..empty_payload()
        }
    }

    #[test]
    fn legacy_snapshot_restores_the_whole_file_while_it_still_parses() {
        let (_dir, paths, path) =
            storage_fixture(br#"{"agy.onboarding.lastLoginUsername":"new@example.test"}"#);
        let payload = legacy_snapshot_payload(br#"{"telemetry":{"enabled":true}}"#);
        restore_app_storage(&paths, &payload).unwrap();
        assert_eq!(
            storage_state(&path),
            serde_json::json!({"telemetry": {"enabled": true}})
        );
    }

    #[test]
    fn legacy_snapshot_does_not_recreate_a_removed_app_storage_file() {
        let (_dir, paths, path) = storage_fixture(br#"{"telemetry":{"enabled":true}}"#);
        let payload = legacy_snapshot_payload(br#"{"telemetry":{"enabled":true}}"#);
        fs::remove_file(&path).unwrap();
        restore_app_storage(&paths, &payload).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn legacy_snapshot_refuses_to_overwrite_corrupt_app_storage() {
        let (_dir, paths, path) = storage_fixture(br#"{"telemetry":{"enabled":true}}"#);
        let payload = legacy_snapshot_payload(br#"{"telemetry":{"enabled":true}}"#);
        for corrupt in [b"not json".as_slice(), b"[]".as_slice(), b"\"text\""] {
            fs::write(&path, corrupt).unwrap();
            let error = restore_app_storage(&paths, &payload).unwrap_err();
            assert!(matches!(error, CoreError::RecoveryRequired(_)), "{error}");
            assert_eq!(fs::read(&path).unwrap(), corrupt);
        }
    }

    #[test]
    fn legacy_snapshot_must_be_a_json_object() {
        let (_dir, paths, path) = storage_fixture(br#"{"telemetry":{"enabled":true}}"#);
        for snapshot in [b"not json".as_slice(), b"[]".as_slice(), b"\"text\""] {
            let error =
                restore_app_storage(&paths, &legacy_snapshot_payload(snapshot)).unwrap_err();
            assert!(matches!(error, CoreError::RecoveryRequired(_)), "{error}");
            assert_eq!(
                storage_state(&path),
                serde_json::json!({"telemetry": {"enabled": true}})
            );
        }
    }
}
