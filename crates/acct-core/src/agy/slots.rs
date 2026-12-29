use std::{
    collections::{hash_map::RandomState, BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs,
    hash::BuildHasher,
    io,
    panic::{catch_unwind, resume_unwind, AssertUnwindSafe},
    path::{Component, Path, PathBuf},
    process::Stdio,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

use acct_protocol::{
    safe_agy_action_url, AccountAction, AccountActionData, AccountEntry, AccountProvider,
    AgyLoginBilling, AgyLoginReceipt, JobBinding, AGY_ACTION_ALLOWED_HOSTS,
};
use base64::{
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use crate::{
    codex::headless::{self, RunResult, RunTarget},
    grant_use::{Fingerprint, GrantUse, Provider as GrantProvider},
    journal::home_string,
    native_lock::{NativeLockSet, NativeResource},
    paths::Paths,
    vault::{
        atomic_write, create_private_dir, decode_json, encode_json, read_bytes,
        reject_reparse_or_symlink, remove_file, resolved_path, within, OperationLock,
        PlatformCrypto, VaultCrypto,
    },
    CoreError,
};

use super::require_tx_clear;

/// A shared native resource is not a vault alias or a --data-dir. Both native
/// layouts share the same .gemini directory key. Windows transactions also
/// inspect/change one fixed same-principal WCM target, and Linux switches
/// control one same-principal user service.
#[derive(Clone, Copy)]
pub(super) enum SharedNativeScope {
    Windows,
    #[cfg(any(unix, test))]
    Linux,
    Snapshot,
}

pub(super) fn native_resources(
    paths: &Paths,
    scope: SharedNativeScope,
) -> Result<Vec<NativeResource>, CoreError> {
    let mut resources = vec![NativeResource::directory(&paths.gemini_dir())?];
    match scope {
        SharedNativeScope::Windows => resources.push(NativeResource::Principal(
            "agy-windows-wcm-gemini-antigravity-unified",
        )),
        #[cfg(any(unix, test))]
        SharedNativeScope::Linux => resources.push(NativeResource::Principal(
            "agy-linux-antigravity-cli-daemon.service",
        )),
        SharedNativeScope::Snapshot => {
            // File-only Windows snapshots do not query WCM. A transaction
            // still intersects the identical .gemini resource.
            #[cfg(windows)]
            if super::windows::StorageMode::current() == super::windows::StorageMode::Keyring {
                resources.push(NativeResource::Principal(
                    "agy-windows-wcm-gemini-antigravity-unified",
                ));
            }
        }
    }
    if let Some(path) = paths
        .agy_app_storage_path()
        .filter(|_| !matches!(scope, SharedNativeScope::Snapshot))
    {
        resources.push(NativeResource::file(&path)?);
    }
    Ok(resources)
}

/// Transaction-fence metadata only; no native provider, vault or credential access.
pub(crate) fn inspect_transaction_scope(
    paths: &Paths,
) -> crate::native_lock::NativeFenceObservation {
    use crate::native_lock::{inspect_scope, NativeFenceObservation};
    #[cfg(windows)]
    let scope = SharedNativeScope::Windows;
    #[cfg(unix)]
    let scope = SharedNativeScope::Linux;
    let Some(fixture_home) = paths.codex_accounts_root.parent() else {
        return NativeFenceObservation::Unavailable;
    };
    match native_resources(paths, scope) {
        Ok(resources) => inspect_scope(&paths.data_dir, fixture_home, &resources),
        Err(_) => NativeFenceObservation::Unavailable,
    }
}

/// Acquire after the legacy operation lock. The inner transaction/recovery
/// receives this lease by its caller's lifetime, never re-acquires it.
pub(super) fn native_lease(
    paths: &Paths,
    scope: SharedNativeScope,
    exclusive: bool,
) -> Result<NativeLockSet, CoreError> {
    let fixture_home = paths
        .codex_accounts_root
        .parent()
        .ok_or_else(|| CoreError::blocked("Cannot resolve AGY resource lock principal"))?;
    let resources = native_resources(paths, scope)?;
    if exclusive {
        NativeLockSet::acquire(&paths.data_dir, fixture_home, &resources)
    } else {
        NativeLockSet::observe(&paths.data_dir, fixture_home, &resources)
    }
}

pub(super) fn clear_native_pending(paths: &Paths, lease: &NativeLockSet) -> Result<(), CoreError> {
    require_tx_clear(&paths.data_dir)?;
    lease.clear_pending().map_err(|_|CoreError::RecoveryRequired("The AGY transaction journal is clear, but its native coordination record could not be cleared. Inspect the current login and recover again from this data directory; no automatic retry".into()))
}

pub(crate) mod backup_restore;
pub(crate) mod live;
mod login_coordination;
mod routes;
#[cfg(any(unix, test))]
pub(crate) mod unix_layout;
pub use login_coordination::{login_receipt, project_note};
#[cfg(any(unix, test))]
pub use unix_layout::UnixLayout;

#[cfg(all(unix, test))]
pub(crate) const TOKEN_PATH: &str = "antigravity-cli/antigravity-oauth-token";
#[cfg(all(unix, test))]
pub(crate) const JETSKI_TOKEN_PATH: &str = "jetski-standalone-oauth-token";
#[cfg(windows)]
pub(crate) const TOKEN_PATH: &str = super::windows::UNIFIED_CLI_PATH;
#[cfg(windows)]
pub(crate) const JETSKI_TOKEN_PATH: &str = super::windows::UNIFIED_DESKTOP_PATH;
const EXPIRED: &str = "1970-01-01T00:00:00Z";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AgyOAuthTokenFile {
    /// `None` when AGY omitted the field, which is not the same as `"consumer"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<AuthMethod>,
    pub id_token_email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    pub token: AgyOAuthToken,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wif_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_type: Option<String>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, Value>,
}

/// AGY records consumer and business (GCP project) credentials in the same store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthMethod {
    Consumer,
    Business,
    Gcp,
    Other(String),
}

impl AuthMethod {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Consumer => "consumer",
            Self::Business => "business",
            Self::Gcp => "gcp",
            Self::Other(method) => method,
        }
    }

    pub fn is_business(&self) -> bool {
        matches!(self, Self::Business | Self::Gcp)
    }

    pub(super) fn from_raw(raw: &str) -> Self {
        let raw = raw.trim();
        if raw.is_empty() || raw.eq_ignore_ascii_case("consumer") {
            Self::Consumer
        } else if raw.eq_ignore_ascii_case("business") {
            Self::Business
        } else if raw.eq_ignore_ascii_case("gcp") {
            Self::Gcp
        } else {
            Self::Other(raw.to_owned())
        }
    }
}

impl Serialize for AuthMethod {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for AuthMethod {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Option::<String>::deserialize(deserializer)?
            .as_deref()
            .map_or(Self::Consumer, Self::from_raw))
    }
}

impl AgyOAuthTokenFile {
    // Keep the native region field untouched in older vaults and on every write.
    pub(super) fn effective_location(&self) -> Option<&str> {
        if !self.region_is_consistent() {
            return None;
        }
        self.location
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| self.extra.get("region").and_then(text))
    }

    pub fn auth_method_str(&self) -> Option<&str> {
        self.auth_method.as_ref().map(AuthMethod::as_str)
    }

    pub fn is_business(&self) -> bool {
        self.auth_method
            .as_ref()
            .is_some_and(AuthMethod::is_business)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgyOAuthToken {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: TokenType,
    pub expiry: String,
    pub expires_in: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenType {
    Bearer,
}

pub fn parse_cli_token(raw: &[u8]) -> Result<AgyOAuthTokenFile, CoreError> {
    let value: Value = decode_json(raw, "AGY token file")
        .map_err(|_| CoreError::CredentialInvalid("Invalid AGY token file".into()))?;
    parse_cli_token_value(&value)
}

fn parse_cli_token_value(value: &Value) -> Result<AgyOAuthTokenFile, CoreError> {
    let fields = &value["token"];
    normalized_token(
        text(&value["id_token_email"]).unwrap_or_default(),
        text(&value["id_token"]),
        fields,
        text(&fields["expiry"]).map(str::to_owned),
        value,
        extra_fields(value),
    )
    .ok_or_else(|| CoreError::CredentialInvalid("AGY credentials have no refresh token".into()))
}

/// Top-level `StoredToken` fields; everything else is preserved as `extra`.
const TOKEN_FIELDS: [&str; 10] = [
    "auth_method",
    "id_token_email",
    "id_token",
    "token",
    "project_id",
    "location",
    "user_tier",
    "writer_id",
    "wif_provider",
    "license_type",
];

/// Unknown top-level `StoredToken` keys that must survive a round trip.
fn extra_fields(metadata: &Value) -> BTreeMap<String, Value> {
    metadata.as_object().map_or_else(BTreeMap::new, |object| {
        object
            .iter()
            .filter(|(key, _)| !TOKEN_FIELDS.contains(&key.as_str()))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect()
    })
}

/// `metadata` is the top-level object; `fields` is its `token` member.
fn normalized_token(
    email: &str,
    id_token: Option<&str>,
    fields: &Value,
    expiry: Option<String>,
    metadata: &Value,
    extra: BTreeMap<String, Value>,
) -> Option<AgyOAuthTokenFile> {
    let metadata_text = |key: &str| {
        text(&metadata[key])
            .or_else(|| text(&fields[key]))
            .map(str::to_owned)
    };
    Some(AgyOAuthTokenFile {
        auth_method: metadata_text("auth_method")
            .as_deref()
            .map(AuthMethod::from_raw),
        id_token_email: email.into(),
        id_token: id_token.map(str::to_owned),
        token: AgyOAuthToken {
            access_token: text(&fields["access_token"]).unwrap_or_default().into(),
            refresh_token: text(&fields["refresh_token"])?.into(),
            token_type: TokenType::Bearer,
            expiry: expiry.unwrap_or_else(|| EXPIRED.into()),
            expires_in: integer(&fields["expires_in"]).unwrap_or_default(),
        },
        project_id: metadata_text("project_id"),
        location: metadata_text("location"),
        user_tier: metadata_text("user_tier"),
        writer_id: metadata_text("writer_id"),
        wif_provider: metadata_text("wif_provider"),
        license_type: metadata_text("license_type"),
        extra,
    })
}

/// Keep slot metadata that a provider refresh did not write back.
pub(crate) fn merge_token_metadata(written: &mut AgyOAuthTokenFile, candidate: &AgyOAuthTokenFile) {
    fn fill(target: &mut Option<String>, source: &Option<String>) {
        if target.is_none() {
            target.clone_from(source);
        }
    }
    if written.id_token.is_none() {
        written.id_token.clone_from(&candidate.id_token);
    }
    // AGY omits the field when it does not restate it, so only an explicit value wins.
    if written.auth_method.is_none() {
        written.auth_method.clone_from(&candidate.auth_method);
    }
    fill(&mut written.project_id, &candidate.project_id);
    if written.effective_location().is_none() {
        fill(&mut written.location, &candidate.location);
    }
    fill(&mut written.user_tier, &candidate.user_tier);
    fill(&mut written.writer_id, &candidate.writer_id);
    fill(&mut written.wif_provider, &candidate.wif_provider);
    fill(&mut written.license_type, &candidate.license_type);
    for (key, value) in &candidate.extra {
        written
            .extra
            .entry(key.clone())
            .or_insert_with(|| value.clone());
    }
}

fn text(value: &Value) -> Option<&str> {
    value
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
}

fn integer(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| text(value)?.parse().ok())
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn refresh_hash(token: &AgyOAuthTokenFile) -> String {
    sha256(token.token.refresh_token.as_bytes())
}

pub fn extract_jwt_sub(id_token: &str) -> Option<String> {
    let mut parts = id_token.split('.');
    parts.next()?;
    let payload = parts.next()?;
    parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(payload)
        .or_else(|_| URL_SAFE.decode(payload))
        .ok()?;
    let claims: Value = serde_json::from_slice(&decoded).ok()?;
    text(&claims["sub"]).map(str::to_owned)
}

pub fn unverified_sub(email: &str) -> String {
    format!(
        "unverified:{}",
        sha256(email.trim().to_lowercase().as_bytes())
    )
}

pub(crate) fn token_sub(token: &AgyOAuthTokenFile) -> String {
    token
        .id_token
        .as_deref()
        .and_then(extract_jwt_sub)
        .unwrap_or_else(|| unverified_sub(&token.id_token_email))
}

pub fn new_credential_id() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let counter = NEXT.fetch_add(1, Ordering::Relaxed);
    let entropy = RandomState::new();
    let mut hash = Sha256::new();
    hash.update(counter.to_le_bytes());
    hash.update(std::process::id().to_le_bytes());
    hash.update(entropy.hash_one((counter, 0)).to_le_bytes());
    hash.update(entropy.hash_one((counter, 1)).to_le_bytes());
    let mut bytes = hash.finalize();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct AgyVault {
    pub accounts: Vec<AgyAccount>,
    pub credentials: Vec<AgyCredentialSlot>,
    pub active: Option<ActiveAgyRecord>,
    #[serde(default)]
    pub pending_refresh: BTreeMap<String, AgyOAuthTokenFile>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub project_notes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub login_receipts: BTreeMap<String, AgyLoginReceipt>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AgyAccount {
    pub sub: String,
    pub email: String,
    pub alias: String,
    pub disabled: bool,
    pub status: AccountStatus,
    pub updated_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    Ok,
    Revoked,
    ValidationRequired,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AgyCredentialSlot {
    pub credential_id: String,
    pub account_sub: String,
    /// None uses the primary account alias. Multiple credentials on one billing route share this name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    pub label: String,
    pub source: CredentialSource,
    pub refresh_hash: String,
    pub token_payload: AgyOAuthTokenFile,
    pub health: CredentialHealth,
    pub last_verified_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialSource {
    AntigravityTools,
    DeviceCapture,
    NativeAgyLogin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialHealth {
    Valid,
    Revoked,
    Unverified,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveAgyRecord {
    pub sub: String,
    pub credential_id: String,
    pub email: String,
    pub refresh_hash: String,
    pub token_sha256: String,
    pub backed_up_refresh_hash: String,
}

impl ActiveAgyRecord {
    pub fn new(slot: &AgyCredentialSlot, live_token: &AgyOAuthTokenFile, raw: &[u8]) -> Self {
        let fingerprint = refresh_hash(live_token);
        Self {
            sub: slot.account_sub.clone(),
            credential_id: slot.credential_id.clone(),
            email: live_token.id_token_email.clone(),
            refresh_hash: fingerprint.clone(),
            token_sha256: sha256(raw),
            backed_up_refresh_hash: fingerprint,
        }
    }
}

fn same_name(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
}

fn validate_alias(alias: &str) -> Result<(), CoreError> {
    if alias.is_empty() || alias.trim() != alias || alias.chars().any(char::is_control) {
        return Err(CoreError::InvalidArgs("Invalid AGY account alias".into()));
    }
    Ok(())
}

impl AgyVault {
    pub fn slot(&self, credential_id: &str) -> Option<&AgyCredentialSlot> {
        self.credentials
            .iter()
            .find(|slot| slot.credential_id == credential_id)
    }

    fn slot_mut(&mut self, credential_id: &str) -> Result<&mut AgyCredentialSlot, CoreError> {
        self.credentials
            .iter_mut()
            .find(|slot| slot.credential_id == credential_id)
            .ok_or_else(|| CoreError::InvalidArgs("AGY credential slot does not exist".into()))
    }

    pub fn resolve_account(&self, name: &str) -> Result<&AgyAccount, CoreError> {
        let mut accounts = self.accounts.iter();
        let found = if let Some(slot) = self.named_slot(name) {
            accounts.find(|account| account.sub == slot.account_sub)
        } else if let Some(account) = accounts
            .clone()
            .find(|account| same_name(&account.alias, name))
        {
            Some(account)
        } else {
            self.unique_account_by_email(
                name,
                "AGY email matches multiple accounts. Use the account alias",
            )?
        };
        found.ok_or_else(|| CoreError::InvalidArgs("AGY account does not exist".into()))
    }

    fn unique_account_by_email(
        &self,
        email: &str,
        ambiguity_message: &str,
    ) -> Result<Option<&AgyAccount>, CoreError> {
        let mut matches = self
            .accounts
            .iter()
            .filter(|account| same_name(&account.email, email));
        let first = matches.next();
        if matches.next().is_some() {
            return Err(CoreError::InvalidArgs(ambiguity_message.into()));
        }
        Ok(first)
    }

    pub(crate) fn preferred_slot(&self, sub: &str) -> Option<&AgyCredentialSlot> {
        self.route_slot(sub, None)
    }

    pub fn resolve_switch_target(
        &self,
        name: &str,
    ) -> Result<(&AgyAccount, &AgyCredentialSlot), CoreError> {
        let account = self.resolve_account(name)?;
        if account.disabled {
            return Err(CoreError::blocked("The AGY account is disabled"));
        }
        Ok((account, self.resolve_slot(name, &account.sub)?))
    }

    fn resolve_slot(&self, name: &str, sub: &str) -> Result<&AgyCredentialSlot, CoreError> {
        let slot = match self.slot(name) {
            Some(slot) => (slot.health != CredentialHealth::Revoked).then_some(slot),
            None => match self.named_slot(name).and_then(|s| s.selector.as_deref()) {
                None => self.preferred_slot(sub),
                selector => self.route_slot(sub, selector),
            },
        };
        slot.ok_or_else(|| {
            CoreError::CredentialInvalid("The AGY account has no usable credential slot".into())
        })
    }

    fn matching_slot(&self, sub: Option<&str>, hash: &str) -> Option<&AgyCredentialSlot> {
        let mut matches = self.credentials.iter().filter(|slot| {
            sub.is_none_or(|sub| slot.account_sub == sub) && slot.refresh_hash == hash
        });
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    }

    pub(crate) fn active_slot(
        &self,
        raw: &[u8],
        token: &AgyOAuthTokenFile,
    ) -> Option<&AgyCredentialSlot> {
        let fingerprint = refresh_hash(token);
        let sub = token_sub(token);
        let known_sub = (!sub.starts_with("unverified:")).then_some(sub.as_str());
        if let Some(slot) = self.active.as_ref().and_then(|active| {
            (active.token_sha256 == sha256(raw) || active.refresh_hash == fingerprint)
                .then(|| self.slot(&active.credential_id))
                .flatten()
                .filter(|slot| {
                    active.sub == slot.account_sub
                        && !token.conflicts_with(&slot.token_payload)
                        && !token.region_conflicts_with(&slot.token_payload)
                        && (token.id_token_email.is_empty()
                            || slot.token_payload.id_token_email.is_empty()
                            || same_name(&token.id_token_email, &slot.token_payload.id_token_email))
                        && known_sub.is_none_or(|sub| slot.account_sub == sub)
                })
        }) {
            return Some(slot);
        }
        self.matching_slot(Some(&sub), &fingerprint)
            .or_else(|| {
                if known_sub.is_none() {
                    self.matching_slot(None, &fingerprint)
                } else {
                    None
                }
            })
            .or_else(|| {
                let pending = self.pending_refresh.get(&fingerprint)?;
                self.matching_slot(known_sub, &refresh_hash(pending))
            })
            .filter(|slot| {
                !token.conflicts_with(&slot.token_payload)
                    && !token.region_conflicts_with(&slot.token_payload)
                    && (token.id_token_email.is_empty()
                        || slot.token_payload.id_token_email.is_empty()
                        || same_name(&token.id_token_email, &slot.token_payload.id_token_email))
            })
    }

    fn check_alias(&self, alias: &str, sub: &str) -> Result<(), CoreError> {
        validate_alias(alias)?;
        if self
            .accounts
            .iter()
            .any(|account| account.sub != sub && same_name(&account.alias, alias))
            || self.named_slot(alias).is_some()
        {
            return Err(CoreError::InvalidArgs(
                "AGY account alias is already in use".into(),
            ));
        }
        Ok(())
    }

    fn ensure_account(
        &mut self,
        sub: &str,
        email: &str,
        alias: Option<&str>,
        preferred_alias: Option<&str>,
    ) -> Result<&mut AgyAccount, CoreError> {
        if let Some(alias) = alias {
            self.check_alias(alias, sub)?;
        }
        let index = if let Some(index) = self.accounts.iter().position(|account| account.sub == sub)
        {
            index
        } else {
            let base =
                preferred_alias
                    .or(alias)
                    .unwrap_or(if email.is_empty() { "agy" } else { email });
            let base = if validate_alias(base).is_err() {
                "agy"
            } else {
                base
            };
            let mut chosen = base.to_owned();
            for suffix in 2.. {
                if self.check_alias(&chosen, sub).is_ok() {
                    break;
                }
                chosen = format!("{base} ({suffix})");
            }
            self.accounts.push(AgyAccount {
                sub: sub.into(),
                email: email.into(),
                alias: chosen,
                disabled: false,
                status: AccountStatus::ValidationRequired,
                updated_at: Utc::now().timestamp(),
            });
            self.accounts.len() - 1
        };
        let account = &mut self.accounts[index];
        if account.email.is_empty() {
            account.email = email.into();
        }
        if let Some(alias) = alias {
            account.alias = alias.into();
        }
        account.updated_at = Utc::now().timestamp();
        Ok(account)
    }

    fn add_slot(
        &mut self,
        sub: &str,
        token: AgyOAuthTokenFile,
        source: CredentialSource,
    ) -> String {
        let id = new_credential_id();
        self.credentials.push(AgyCredentialSlot {
            credential_id: id.clone(),
            account_sub: sub.into(),
            selector: None,
            label: match source {
                CredentialSource::AntigravityTools => "Antigravity Tools",
                CredentialSource::DeviceCapture => "Device capture",
                CredentialSource::NativeAgyLogin => "AGY login",
            }
            .into(),
            source,
            refresh_hash: refresh_hash(&token),
            token_payload: token,
            health: CredentialHealth::Unverified,
            last_verified_at: 0,
            updated_at: Utc::now().timestamp(),
        });
        if let Some(account) = self.accounts.iter_mut().find(|account| account.sub == sub) {
            if account.status == AccountStatus::Revoked {
                account.status = AccountStatus::ValidationRequired;
            }
        }
        self.restore_routes();
        id
    }

    /// Archive a live token against its known outgoing slot or an exact hash match.
    pub fn archive_outgoing_slot(
        &mut self,
        sub: &str,
        outgoing_id: Option<&str>,
        token: AgyOAuthTokenFile,
    ) -> Result<String, CoreError> {
        if !token.region_is_consistent() {
            return Err(CoreError::AgyIdentityMismatch);
        }
        let hash = refresh_hash(&token);
        let matched = self.matching_slot(Some(sub), &hash);
        let outgoing = outgoing_id.and_then(|id| self.slot(id));
        if let Some(outgoing) = outgoing {
            if outgoing.account_sub != sub {
                return Err(CoreError::InvalidArgs(
                    "AGY outgoing slot belongs to another account".into(),
                ));
            }
            if let Some(slot) = matched.filter(|slot| slot.credential_id != outgoing.credential_id)
            {
                // The observed token already belongs to a sibling; leave both slots intact.
                return Ok(slot.credential_id.clone());
            }
        }
        if let Some(slot) = outgoing.or(matched) {
            let id = slot.credential_id.clone();
            let backed_up = self.active.as_ref().is_some_and(|active| {
                active.credential_id == id && active.backed_up_refresh_hash == hash
            });
            let pending = self
                .pending_refresh
                .get(&hash)
                .is_some_and(|pending| refresh_hash(pending) == slot.refresh_hash);
            if slot.refresh_hash == hash || !(backed_up || pending) {
                self.update_token(&id, token)?;
            }
            return Ok(id);
        }
        self.ensure_account(sub, &token.id_token_email, None, None)?;
        Ok(self.add_slot(sub, token, CredentialSource::DeviceCapture))
    }

    pub(crate) fn update_token(
        &mut self,
        id: &str,
        mut token: AgyOAuthTokenFile,
    ) -> Result<(), CoreError> {
        let hash = refresh_hash(&token);
        if self
            .credentials
            .iter()
            .any(|s| s.credential_id != id && s.refresh_hash == hash)
        {
            return Err(CoreError::AgyIdentityMismatch);
        }
        let slot = self.slot_mut(id)?;
        if token.conflicts_with(&slot.token_payload)
            || token.region_conflicts_with(&slot.token_payload)
            || (!slot.account_sub.starts_with("unverified:")
                && token
                    .id_token
                    .as_deref()
                    .and_then(extract_jwt_sub)
                    .is_some_and(|sub| sub != slot.account_sub))
            || (!token.id_token_email.is_empty()
                && !slot.token_payload.id_token_email.is_empty()
                && !same_name(&token.id_token_email, &slot.token_payload.id_token_email))
        {
            return Err(CoreError::AgyIdentityMismatch);
        }
        // A newly read token may omit optional metadata this slot already knows.
        merge_token_metadata(&mut token, &slot.token_payload);
        slot.refresh_hash = refresh_hash(&token);
        slot.token_payload = token;
        slot.updated_at = Utc::now().timestamp();
        Ok(())
    }

    pub(crate) fn revoke_slot(&mut self, id: &str) -> Result<(), CoreError> {
        let slot = self.slot_mut(id)?;
        slot.health = CredentialHealth::Revoked;
        slot.updated_at = Utc::now().timestamp();
        let sub = slot.account_sub.clone();
        self.update_status(&sub);
        Ok(())
    }

    pub(crate) fn mark_validation_required(&mut self, sub: &str) {
        if let Some(account) = self.accounts.iter_mut().find(|account| account.sub == sub) {
            account.status = AccountStatus::ValidationRequired;
            account.updated_at = Utc::now().timestamp();
        }
    }

    fn update_status(&mut self, sub: &str) {
        if let Some(account) = self.accounts.iter_mut().find(|account| account.sub == sub) {
            let mut slots = self
                .credentials
                .iter()
                .filter(|slot| slot.account_sub == sub);
            account.status = if slots
                .clone()
                .any(|slot| slot.health == CredentialHealth::Valid)
            {
                AccountStatus::Ok
            } else if slots.all(|slot| slot.health == CredentialHealth::Revoked) {
                AccountStatus::Revoked
            } else {
                AccountStatus::ValidationRequired
            };
            account.updated_at = Utc::now().timestamp();
        }
    }

    pub(crate) fn pending_source(&self, hash: &str) -> String {
        if self.pending_refresh.contains_key(hash) {
            hash.into()
        } else {
            self.pending_refresh
                .iter()
                .find(|(_, token)| refresh_hash(token) == hash)
                .map_or_else(|| hash.into(), |(source, _)| source.clone())
        }
    }

    // A refresh returned by a provider is not a verified replacement for the
    // saved slot yet. Only the explicit verification path may use this token;
    // other native operations must not reuse the potentially superseded grant.
    pub(crate) fn requires_pending_verification(&self, slot: &AgyCredentialSlot) -> bool {
        self.pending_refresh
            .get(&slot.refresh_hash)
            .is_some_and(|pending| refresh_hash(pending) != slot.refresh_hash)
    }

    /// Ordinary activation may consume the current, already-assigned end of a
    /// historical rotation chain. It may never activate a superseded or
    /// ambiguous grant. Check the complete connected component, not just one
    /// map entry (multiple legacy rotations can share an ancestor).
    pub(crate) fn switch_pending_conflict(&self, slot: &AgyCredentialSlot) -> bool {
        if self
            .credentials
            .iter()
            .filter(|s| s.credential_id == slot.credential_id)
            .count()
            != 1
            || slot.token_payload.token.refresh_token.trim().is_empty()
            || refresh_hash(&slot.token_payload) != slot.refresh_hash
        {
            return true;
        }
        let mut component = BTreeSet::from([slot.refresh_hash.clone()]);
        loop {
            let before = component.len();
            for (source, pending) in &self.pending_refresh {
                let next = refresh_hash(pending);
                if component.contains(source) || component.contains(&next) {
                    component.insert(source.clone());
                    component.insert(next);
                }
            }
            if component.len() == before {
                break;
            }
        }
        if self
            .credentials
            .iter()
            .any(|s| s.credential_id != slot.credential_id && component.contains(&s.refresh_hash))
        {
            return true;
        }
        if self.pending_refresh.contains_key(&slot.refresh_hash) {
            return true;
        }
        // All connected edges must terminate at the present exact saved slot;
        // cycles or leaves not equal to that current grant are unresolved.
        component.iter().any(|start| {
            let mut seen = BTreeSet::new();
            let mut at = start.clone();
            loop {
                if at == slot.refresh_hash {
                    break false;
                }
                if !seen.insert(at.clone()) {
                    break true;
                }
                let Some(pending) = self.pending_refresh.get(&at) else {
                    break true;
                };
                if pending.conflicts_with(&slot.token_payload)
                    || pending.region_conflicts_with(&slot.token_payload)
                    || pending
                        .id_token
                        .as_deref()
                        .and_then(extract_jwt_sub)
                        .is_some_and(|sub| sub != slot.account_sub)
                    || (!pending.id_token_email.is_empty()
                        && !slot.token_payload.id_token_email.is_empty()
                        && !same_name(&pending.id_token_email, &slot.token_payload.id_token_email))
                {
                    break true;
                }
                at = refresh_hash(pending);
            }
        })
    }

    pub(crate) fn stash_refresh(
        &mut self,
        source_hash: String,
        credential_id: Option<&str>,
        token: AgyOAuthTokenFile,
    ) -> Result<(), CoreError> {
        if let Some(id) = credential_id {
            self.update_token(id, token.clone())?;
        }
        self.pending_refresh.insert(source_hash, token);
        Ok(())
    }

    pub(crate) fn record_isolated_token(
        &mut self,
        id: &str,
        previous: &AgyOAuthTokenFile,
        written: AgyOAuthTokenFile,
    ) -> Result<bool, CoreError> {
        let hash = refresh_hash(previous);
        let slot = self
            .slot(id)
            .ok_or_else(|| CoreError::blocked("Missing AGY slot during writeback"))?;
        let expected = AgyIdentity {
            sub: slot.account_sub.clone(),
            email: previous.id_token_email.clone(),
        };
        // Keep the immediately preceding grant in the chain even if it was
        // itself previously rotated. Otherwise replacing an ancestor's entry
        // would make an unconfirmed second rotation invisible to this slot.
        let source_hash = hash.clone();
        let checked =
            verify_refresh_candidate(self, &source_hash, previous, &written, &expected, Some(id));
        if refresh_hash(&written) == hash {
            checked?;
            self.update_token(id, written)?;
            return Ok(false);
        }
        let explicit_subject = written.id_token.as_deref().and_then(extract_jwt_sub);
        let confirmed = checked.is_ok()
            && verified_sub(&expected.sub)
                .is_some_and(|sub| explicit_subject.as_deref() == Some(sub))
            && !expected.email.is_empty()
            && !written.id_token_email.is_empty()
            && same_name(&expected.email, &written.id_token_email)
            && exact_isolated_rotation_route(previous, &written);
        if confirmed {
            self.stash_refresh(source_hash, Some(id), written)?;
            Ok(false)
        } else {
            // Keep the actual child credential unassigned. Any incomplete or
            // contradictory route/identity requires explicit verification;
            // neither a same email nor a missing JWT is replacement proof.
            self.retain_unconfirmed_isolated_token(id, previous, written)
        }
    }

    pub(crate) fn retain_unconfirmed_isolated_token(
        &mut self,
        id: &str,
        previous: &AgyOAuthTokenFile,
        written: AgyOAuthTokenFile,
    ) -> Result<bool, CoreError> {
        let hash = refresh_hash(previous);
        if refresh_hash(&written) == hash {
            return Err(CoreError::AgyIdentityMismatch);
        }
        let slot = self
            .slot(id)
            .ok_or_else(|| CoreError::blocked("Missing AGY writeback slot"))?;
        if slot.refresh_hash != hash || self.requires_pending_verification(slot) {
            return Err(CoreError::blocked(
                "The AGY slot or its pending authorization changed during writeback",
            ));
        }
        self.stash_refresh(hash, None, written)?;
        let slot = self.slot_mut(id)?;
        slot.health = CredentialHealth::Unverified;
        let sub = slot.account_sub.clone();
        self.update_status(&sub);
        Ok(true)
    }

    fn merge_verified(&mut self, previous_sub: &str, identity: &AgyIdentity) {
        if previous_sub != identity.sub {
            if let Some(old) = self
                .accounts
                .iter()
                .position(|account| account.sub == previous_sub)
            {
                if let Some(real) = self
                    .accounts
                    .iter()
                    .position(|account| account.sub == identity.sub)
                {
                    self.accounts[real].disabled |= self.accounts[old].disabled;
                    let alias = self.accounts.remove(old).alias;
                    let previous = self
                        .credentials
                        .iter()
                        .find(|s| s.account_sub == previous_sub && s.selector.is_none());
                    if let Some(previous) = previous {
                        let name = self
                            .credentials
                            .iter()
                            .find(|s| {
                                s.account_sub == identity.sub
                                    && s.token_payload.same_display_route(&previous.token_payload)
                            })
                            .map_or(Some(alias), |existing| existing.selector.clone());
                        for slot in self
                            .credentials
                            .iter_mut()
                            .filter(|s| s.account_sub == previous_sub && s.selector.is_none())
                        {
                            slot.selector.clone_from(&name);
                        }
                    }
                } else {
                    self.accounts[old].sub.clone_from(&identity.sub);
                }
            }
            for slot in self
                .credentials
                .iter_mut()
                .filter(|slot| slot.account_sub == previous_sub)
            {
                slot.account_sub.clone_from(&identity.sub);
            }
        }
        if let Some(account) = self
            .accounts
            .iter_mut()
            .find(|account| account.sub == identity.sub)
        {
            account.email.clone_from(&identity.email);
        }
        if let Some(active) = self
            .active
            .as_mut()
            .filter(|active| active.sub == previous_sub)
        {
            active.sub.clone_from(&identity.sub);
            active.email.clone_from(&identity.email);
        }
        self.restore_routes();
        self.update_status(&identity.sub);
    }
}

pub struct AgyStore<'a> {
    pub(crate) paths: &'a Paths,
    pub(crate) crypto: PlatformCrypto,
}

impl<'a> AgyStore<'a> {
    pub fn new(paths: &'a Paths) -> Self {
        Self {
            paths,
            crypto: PlatformCrypto::default(),
        }
    }

    pub fn lock(&self) -> Result<OperationLock, CoreError> {
        OperationLock::acquire(&self.paths.data_dir)
    }

    pub(crate) fn lock_clear(&self) -> Result<OperationLock, CoreError> {
        let lock = self.lock()?;
        require_tx_clear(&self.paths.data_dir)?;
        Ok(lock)
    }

    fn path(&self) -> PathBuf {
        self.paths.data_dir.join(if cfg!(windows) {
            "agy-vault.dpapi"
        } else {
            "agy-vault.json"
        })
    }

    pub fn load(&self) -> Result<AgyVault, CoreError> {
        Ok(self.load_readonly()?.unwrap_or_default())
    }

    /// Read the vault without creating the data directory or the operation lock,
    /// for read-only commands that must leave the disk untouched. `None` means no
    /// vault exists yet.
    pub(crate) fn load_readonly(&self) -> Result<Option<AgyVault>, CoreError> {
        let (vault, raw) = self.load_with_version()?;
        Ok(raw.map(|_| vault))
    }

    /// Return exact bytes used to decode this vault, not a second read or
    /// re-encrypted snapshot. Only local private version evidence may use them.
    pub(crate) fn raw_version(&self) -> Result<Option<Vec<u8>>, CoreError> {
        read_bytes(&self.path(), true)
    }

    pub(crate) fn load_with_version(&self) -> Result<(AgyVault, Option<Vec<u8>>), CoreError> {
        let raw = self.raw_version()?;
        let Some(bytes) = raw.as_ref() else {
            return Ok((AgyVault::default(), None));
        };
        let mut vault: AgyVault =
            decode_json(&self.crypto.decrypt(bytes)?, "AGY credential vault")?;
        vault.restore_routes();
        Ok((vault, raw))
    }

    /// The caller holds the operation lock while changing the vault.
    pub fn save(&self, vault: &AgyVault) -> Result<(), CoreError> {
        atomic_write(&self.path(), &self.crypto.encrypt(&encode_json(vault)?)?)
    }

    /// Called inside the operation lock, which also gates new isolated runs.
    /// An already running child may still rotate its own copy of this token.
    pub(crate) fn check_slot_idle(&self, id: &str) -> Result<Option<OperationLock>, CoreError> {
        let root = self.paths.agy_homes_dir();
        let lock = OperationLock::shared_if_present(&root, &run_lock_name(id))?;
        require_run_finished(&root.join(managed_home_name(id)))?;
        Ok(lock)
    }

    pub(super) fn check_switch_idle(
        &self,
        vault: &AgyVault,
        target: &str,
    ) -> Result<(), CoreError> {
        // The operation lock prevents new managed runs until the switch completes.
        for id in
            std::iter::once(target).chain(vault.active.iter().map(|a| a.credential_id.as_str()))
        {
            let _idle = self.check_slot_idle(id)?;
            let home = self.paths.agy_homes_dir().join(managed_home_name(id));
            let _presence = lock_present_conversations(&home)?;
        }
        Ok(())
    }

    pub(crate) fn grant_profile(&self) -> Result<&Path, CoreError> {
        self.paths
            .codex_accounts_root
            .parent()
            .ok_or_else(|| CoreError::blocked("Cannot establish the AGY grant lock principal"))
    }

    pub(crate) fn acquire_grant(&self, token: &AgyOAuthTokenFile) -> Result<GrantUse, CoreError> {
        GrantUse::acquire(
            &self.paths.data_dir,
            self.grant_profile()?,
            GrantProvider::Agy,
            Fingerprint::from_refresh(&token.token.refresh_token)?,
        )
    }

    pub(crate) fn isolated_dir(&self, prefix: &str) -> Result<TempDir, CoreError> {
        let root = resolved_path(&self.paths.data_dir.join("verify"))?;
        create_private_dir(&root)?;
        let mut builder = tempfile::Builder::new();
        builder.prefix(prefix);
        #[cfg(unix)]
        {
            use std::{fs::Permissions, os::unix::fs::PermissionsExt};
            builder.permissions(Permissions::from_mode(0o700));
        }
        Ok(builder.tempdir_in(root)?)
    }
}

pub(crate) fn write_isolated_token(dir: &Path, token: &AgyOAuthTokenFile) -> Result<(), CoreError> {
    #[cfg(unix)]
    return unix_layout::write_isolated(dir, unix_layout::UnixLayout::Legacy, token);
    #[cfg(windows)]
    require_unified_isolated_profile(dir)?;
    #[cfg(windows)]
    atomic_write(&dir.join(TOKEN_PATH), &encode_json(token)?)
}

pub(crate) fn read_isolated_token(dir: &Path) -> Result<Option<AgyOAuthTokenFile>, CoreError> {
    #[cfg(unix)]
    return unix_layout::read_isolated(dir, None);
    #[cfg(windows)]
    require_unified_isolated_profile(dir)?;
    #[cfg(windows)]
    read_bytes(&dir.join(TOKEN_PATH), true)?
        .as_deref()
        .map(parse_cli_token)
        .transpose()
}

/// Bind the durable roster even when a Linux reconciliation is preparing an
/// in-memory change not yet saved. Compare only a digest; never report its contents.
pub(super) fn prelaunch_vault_digest(store: &AgyStore<'_>) -> Result<[u8; 32], CoreError> {
    Ok(Sha256::digest(encode_json(&store.load()?)?).into())
}

/// A typed spawn failure alone is insufficient if the staged input changed.
/// The grant lease independently checks the original pending-marker generation.
// Keep the staged input and original-generation receipt explicit at both callers.
#[allow(clippy::too_many_arguments)]
pub(super) fn cancel_unstarted_isolated(
    store: &AgyStore<'_>,
    grant: GrantUse,
    dir: TempDir,
    before: [u8; 32],
    staged: &AgyOAuthTokenFile,
    #[cfg(any(unix, test))] layout: Option<UnixLayout>,
    earlier_dispatched: bool,
    error: CoreError,
) -> CoreError {
    let cancel = (|| {
        let _presence = lock_present_conversations(dir.path())?;
        let expected = encode_json(staged)?;
        #[cfg(unix)]
        let layout = Some(layout.unwrap_or(UnixLayout::Legacy));
        #[cfg(any(unix, test))]
        let unchanged = if let Some(layout) = layout {
            let sources = unix_layout::Sources::read(dir.path())?;
            sources.layout == Some(layout)
                && sources.cli.as_deref() == Some(expected.as_slice())
                && sources.desktop.is_none()
        } else {
            #[cfg(windows)]
            {
                require_unified_isolated_profile(dir.path())?;
                read_bytes(&dir.path().join(TOKEN_PATH), true)?.as_deref()
                    == Some(expected.as_slice())
                    && read_bytes(&dir.path().join(JETSKI_TOKEN_PATH), true)?.is_none()
            }
            #[cfg(unix)]
            unreachable!("Unix staging has an explicit layout")
        };
        #[cfg(all(windows, not(test)))]
        let unchanged = {
            require_unified_isolated_profile(dir.path())?;
            read_bytes(&dir.path().join(TOKEN_PATH), true)?.as_deref() == Some(expected.as_slice())
                && read_bytes(&dir.path().join(JETSKI_TOKEN_PATH), true)?.is_none()
        };
        if !unchanged || prelaunch_vault_digest(store)? != before {
            return Err(CoreError::RecoveryRequired(
                "The staged AGY credential or saved account changed before cleanup".into(),
            ));
        }
        grant.cancel_before_dispatch()
    })();
    match cancel {
        Ok(()) if earlier_dispatched => uncertain_isolated_grant(
            dir,
            CoreError::RecoveryRequired(
                "A previous isolated AGY attempt may have used the original authorization; only the later unstarted attempt was cancelled".into(),
            ),
        ),
        Ok(()) => error,
        Err(problem) => uncertain_isolated_grant(dir, problem),
    }
}

// Quota can rotate grants, so unlike display-only status it must consider
// every native file source. The isolated CLI file remains mandatory after usage.
#[cfg(any(unix, test))]
pub(super) fn read_quota_file_sources(
    dir: &Path,
    require_cli: bool,
    expected: Option<(&AgyOAuthTokenFile, &str)>,
) -> Result<Option<Vec<u8>>, CoreError> {
    let (selected, contradiction) = read_quota_sources_with_evidence(dir, require_cli, expected)?;
    if contradiction.is_some() {
        return Err(CoreError::AgyIdentityMismatch);
    }
    Ok(selected)
}

pub(super) fn read_quota_sources_with_evidence(
    dir: &Path,
    require_cli: bool,
    expected: Option<(&AgyOAuthTokenFile, &str)>,
) -> Result<(Option<Vec<u8>>, Option<AgyOAuthTokenFile>), CoreError> {
    #[cfg(windows)]
    require_unified_isolated_profile(dir)?;
    #[cfg(unix)]
    let (cli, desktop) = {
        let sources = unix_layout::Sources::read(dir)?;
        (sources.cli, sources.desktop)
    };
    #[cfg(windows)]
    let cli = read_bytes(&dir.join(TOKEN_PATH), true)?;
    #[cfg(windows)]
    let desktop = read_bytes(&dir.join(JETSKI_TOKEN_PATH), true)?;
    quota_source_evidence(cli, desktop, require_cli, expected)
}

fn quota_source_evidence(
    cli: Option<Vec<u8>>,
    desktop: Option<Vec<u8>>,
    require_cli: bool,
    expected: Option<(&AgyOAuthTokenFile, &str)>,
) -> Result<(Option<Vec<u8>>, Option<AgyOAuthTokenFile>), CoreError> {
    if require_cli && cli.is_none() {
        return Err(CoreError::blocked("AGY removed the isolated quota credential; the queried identity could not be confirmed"));
    }
    // Each source must independently agree with what the caller wrote.
    // Comparing only the two sources would miss a contradiction when one
    // omits metadata and another positively identifies a different account.
    let mut contradiction = None;
    if let Some((token, sub)) = expected {
        for raw in [cli.as_deref(), desktop.as_deref()].into_iter().flatten() {
            let observed = parse_cli_token(raw)?;
            if verify_quota_source(&observed, token, sub).is_err() {
                // Preserve the source that actually contradicts the old slot,
                // not a sparse sibling that has omitted the relevant proof.
                if contradiction.is_none() {
                    contradiction = Some(observed);
                }
            }
        }
    }
    Ok((
        super::windows::select_active_sources([cli, desktop])?,
        contradiction,
    ))
}

/// Post-dispatch layout reconciliation only. Sources::read has already
/// rejected mixed names and unsafe files. A different layout must have one
/// actual CLI source, not a desktop source or an inferred fallback.
#[cfg(any(unix, test))]
pub(super) fn isolated_layout_changed(
    sources: &unix_layout::Sources,
    staged: UnixLayout,
    allow_alternate: bool,
    completed: bool,
) -> Result<bool, CoreError> {
    let changed = sources.layout.is_some_and(|actual| actual != staged);
    if changed
        && (!allow_alternate || !completed || sources.cli.is_none() || sources.desktop.is_some())
    {
        return Err(CoreError::RecoveryRequired(
            "AGY wrote an alternate isolated credential layout without a confirmed single CLI result; preserve the original operation".into(),
        ));
    }
    Ok(changed)
}

/// A parsed/imported JWT subject does not establish a previous provider
/// verification. A different native file layout is acceptable only when
/// the exact staged grant already has a durable verified slot and subject.
#[cfg(any(unix, test))]
fn prior_verified_layout_subject<'a>(
    slot: Option<&'a AgyCredentialSlot>,
    staged: &AgyOAuthTokenFile,
    expected_sub: &str,
) -> Result<&'a str, CoreError> {
    slot.filter(|slot| {
        slot.health == CredentialHealth::Valid
            && slot.last_verified_at > 0
            && slot.refresh_hash == refresh_hash(staged)
            && slot.account_sub == expected_sub
    })
    .and_then(|slot| verified_sub(&slot.account_sub))
    .ok_or_else(|| CoreError::RecoveryRequired(
        "The AGY alternate layout cannot be matched to a previously verified authorization. Preserve the original operation; confirm the account through its known layout or a new native sign-in before trying another layout".into(),
    ))
}

#[cfg(unix)]
pub(super) fn read_quota_after_native(
    dir: &Path,
    staged: UnixLayout,
    allow_alternate: bool,
    completed: bool,
    slot: &AgyCredentialSlot,
) -> Result<(Option<Vec<u8>>, Option<AgyOAuthTokenFile>), CoreError> {
    let token = &slot.token_payload;
    let sub = slot.account_sub.as_str();
    let sources = unix_layout::Sources::read(dir)?;
    let changed = isolated_layout_changed(&sources, staged, allow_alternate, completed)?;
    if changed {
        let raw = sources
            .cli
            .as_deref()
            .ok_or(CoreError::AgyIdentityMismatch)?;
        let actual = parse_cli_token(raw)?;
        // Quota has no userinfo verification step. Require positive subject,
        // email and billing evidence even for an unchanged refresh token.
        let subject = prior_verified_layout_subject(Some(slot), token, sub)?;
        verify_quota_source(&actual, token, sub)?;
        if actual
            .id_token
            .as_deref()
            .and_then(extract_jwt_sub)
            .as_deref()
            != Some(subject)
            || token.id_token_email.is_empty()
            || !same_name(&token.id_token_email, &actual.id_token_email)
            || !exact_isolated_rotation_route(token, &actual)
        {
            return Err(CoreError::AgyIdentityMismatch);
        }
    }
    quota_source_evidence(sources.cli, sources.desktop, true, Some((token, sub)))
}

fn verify_quota_source(
    written: &AgyOAuthTokenFile,
    expected: &AgyOAuthTokenFile,
    sub: &str,
) -> Result<(), CoreError> {
    let written_sub = written.id_token.as_deref().and_then(extract_jwt_sub);
    let old_sub = expected.id_token.as_deref().and_then(extract_jwt_sub);
    if (!written.id_token_email.is_empty()
        && !expected.id_token_email.is_empty()
        && !written
            .id_token_email
            .eq_ignore_ascii_case(&expected.id_token_email))
        || written_sub
            .as_ref()
            .zip(old_sub.as_ref())
            .is_some_and(|(a, b)| a != b)
        || (!sub.starts_with("unverified:")
            && written_sub.as_ref().is_some_and(|actual| actual != sub))
        || written.conflicts_with(expected)
        || written
            .project_id
            .as_ref()
            .zip(expected.project_id.as_ref())
            .is_some_and(|(a, b)| a != b)
        || written.region_conflicts_with(expected)
        || written
            .effective_location()
            .zip(expected.effective_location())
            .is_some_and(|(a, b)| !a.eq_ignore_ascii_case(b))
        || written
            .auth_method_str()
            .zip(expected.auth_method_str())
            .is_some_and(|(a, b)| a != b)
        || written
            .license_type
            .as_deref()
            .zip(expected.license_type.as_deref())
            .is_some_and(|(a, b)| !a.eq_ignore_ascii_case(b))
        || written
            .wif_provider
            .as_deref()
            .zip(expected.wif_provider.as_deref())
            .is_some_and(|(a, b)| a != b)
    {
        return Err(CoreError::AgyIdentityMismatch);
    }
    Ok(())
}

/// An older persistent Windows profile needs explicit local recovery; do not
/// start a second native session or silently overwrite its previous credential.
#[cfg(windows)]
fn require_unified_isolated_profile(dir: &Path) -> Result<(), CoreError> {
    for path in [
        "antigravity-cli/antigravity-oauth-token",
        "jetski-standalone-oauth-token",
    ] {
        let previous = dir.join(path);
        reject_reparse_or_symlink(&previous)?;
        match fs::symlink_metadata(&previous) {
            Ok(_) => return Err(CoreError::blocked(
                "This isolated AGY profile uses the previous Windows storage layout. Resolve it locally before running or removing the profile",
            )),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {},
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

pub(super) fn uncertain_isolated_grant(dir: TempDir, error: CoreError) -> CoreError {
    CoreError::RecoveryRequired(format!(
        "The AGY authorization may have been used without a confirmed result. {error}. Inspect the original private profile at {}; if its authorization cannot be confirmed, sign in again directly to the intended AGY account. Do not retry a copied old grant.",
        dir.keep().display()
    ))
}

pub(crate) fn preserve_isolated_dir(dir: TempDir, error: CoreError) -> CoreError {
    CoreError::Internal(format!("Could not preserve AGY credentials in the vault. The private directory was retained at {}. {error}", dir.keep().display()))
}

pub(crate) fn read_active_token(paths: &Paths) -> Result<Option<Vec<u8>>, CoreError> {
    #[cfg(windows)]
    return super::windows::read_active_with(
        paths,
        &super::windows::RealWindowsCredStore,
        super::windows::StorageMode::current(),
    );
    #[cfg(unix)]
    read_file_token(paths)
}

#[cfg(unix)]
pub(super) fn read_file_token(paths: &Paths) -> Result<Option<Vec<u8>>, CoreError> {
    unix_layout::Sources::read(&paths.gemini_dir())?.selected()
}

/// Evidence for status/roster rendering only; never passed to the mutation
/// readers, native refresh, save, switch, quota or grant acquisition.
struct DisplayLogin {
    raw: Option<Vec<u8>>,
    #[cfg(unix)]
    legacy: bool,
    hub_readonly: bool,
}

fn display_login(paths: &Paths) -> Result<DisplayLogin, CoreError> {
    #[cfg(target_os = "linux")]
    {
        display_login_with_hub(paths, super::linux::hub_alias::observe)
    }
    #[cfg(not(target_os = "linux"))]
    {
        ordinary_display_login(paths)
    }
}

#[cfg(target_os = "linux")]
fn display_login_with_hub(
    paths: &Paths,
    observe: impl FnOnce(&Path) -> Result<Option<super::linux::hub_alias::Observation>, CoreError>,
) -> Result<DisplayLogin, CoreError> {
    if let Some(observed) = observe(&paths.gemini_dir())? {
        // A malformed exact source cannot establish an active identity.
        parse_cli_token(&observed.cli)?;
        return Ok(DisplayLogin {
            raw: Some(observed.cli),
            legacy: false,
            hub_readonly: true,
        });
    }
    ordinary_display_login(paths)
}

fn ordinary_display_login(paths: &Paths) -> Result<DisplayLogin, CoreError> {
    #[cfg(windows)]
    {
        Ok(DisplayLogin {
            raw: read_active_token(paths)?,
            hub_readonly: false,
        })
    }
    #[cfg(unix)]
    {
        let sources = unix_layout::Sources::read(&paths.gemini_dir())?;
        Ok(DisplayLogin {
            raw: sources.selected()?,
            legacy: sources.layout == Some(unix_layout::UnixLayout::Legacy),
            hub_readonly: false,
        })
    }
}

fn display_identity(
    paths: &Paths,
    allow_native_probe: bool,
    read: impl FnOnce(&Paths) -> Result<DisplayLogin, CoreError>,
) -> Result<(AgyVault, live::Live, DisplayLogin), CoreError> {
    let store = AgyStore::new(paths);
    let vault = store.load()?;
    let observed = read(paths)?;
    let live = live::Live::from_file(&vault, observed.raw.as_deref());
    #[cfg(unix)]
    let live = {
        let mut live = live;
        if observed.raw.is_some() && observed.legacy && !observed.hub_readonly && allow_native_probe
        {
            // Legacy native status may start a provider; Hub never does.
            if let Ok(_guard) = crate::maintenance_cli::managed_run_guard(
                paths,
                acct_protocol::maintenance_cli::CliTool::Agy,
            ) {
                if let Ok(binary) = super::quota::resolve_binary(None) {
                    if super::quota::detected_version(&binary, 3).is_ok_and(|version| {
                        unix_layout::verified_version_layout(&version)
                            == Some(unix_layout::UnixLayout::Legacy)
                    }) {
                        live.observe(&store, &vault, &binary, 3);
                    }
                }
            }
        }
        live
    };
    #[cfg(windows)]
    let _ = allow_native_probe;
    Ok((vault, live, observed))
}

pub fn active_alias(paths: &Paths) -> Result<Option<String>, CoreError> {
    active_alias_with(paths, display_login)
}
fn active_alias_with(
    paths: &Paths,
    read: impl FnOnce(&Paths) -> Result<DisplayLogin, CoreError>,
) -> Result<Option<String>, CoreError> {
    let native = native_lease(paths, SharedNativeScope::Snapshot, false)?;
    let stable = native.require_clear().is_ok() && !super::has_pending_tx(&paths.data_dir)?;
    let (_, live, observed) = display_identity(paths, stable, read)?;
    Ok(observed.raw.is_some().then(|| {
        live.account
            .map_or_else(|| "active".into(), |account| account.alias)
    }))
}

pub(crate) fn live_account(vault: &AgyVault, raw: &[u8]) -> Option<AgyAccount> {
    let token = parse_cli_token(raw).ok()?;
    let slot = vault.active_slot(raw, &token)?;
    vault.select_account(&slot.credential_id).ok()
}

pub fn list_checked(paths: &Paths) -> Result<Vec<AccountEntry>, CoreError> {
    list_display_with(paths, true, display_login)
}

/// Read saved slots and the live file without invoking an external provider.
pub(crate) fn accounts_from_disk(paths: &Paths) -> Result<Vec<AccountEntry>, CoreError> {
    list_display_with(paths, false, display_login)
}

fn list_display_with(
    paths: &Paths,
    allow_native_probe: bool,
    read: impl FnOnce(&Paths) -> Result<DisplayLogin, CoreError>,
) -> Result<Vec<AccountEntry>, CoreError> {
    let native = native_lease(paths, SharedNativeScope::Snapshot, false)?;
    let stable = native.require_clear().is_ok() && !super::has_pending_tx(&paths.data_dir)?;
    let (vault, live, observed) = display_identity(paths, stable && allow_native_probe, read)?;
    let mut entries = display_entries(
        &vault,
        live,
        observed.raw.as_deref(),
        (!observed.hub_readonly).then_some(paths),
    );
    if !stable || observed.hub_readonly {
        withhold_live_save_proof(&mut entries);
    }
    if observed.hub_readonly {
        // Display the logical roster/active alias without manufacturing
        // exact actionable identity or a live saved-account assertion.
        for entry in &mut entries {
            entry.quota_identity = None;
            entry.reauth_identity = None;
            entry.reauth_pending = None;
        }
    }
    Ok(entries)
}

fn withhold_live_save_proof(entries: &mut [AccountEntry]) {
    for entry in entries.iter_mut().filter(|entry| entry.active) {
        entry.login_save_state = None;
        entry.login_save_binding = None;
    }
}

#[cfg(test)]
fn account_entries(vault: &AgyVault, live: Option<Vec<u8>>) -> Vec<AccountEntry> {
    display_entries(
        vault,
        live::Live::from_file(vault, live.as_deref()),
        live.as_deref(),
        None,
    )
}

// Classify against the same local snapshot as the roster. The binding contains only
// subject/route metadata and the capture decision, never token material or a grant digest.
fn capture_info(
    vault: &AgyVault,
    token: &AgyOAuthTokenFile,
    slot: Option<&AgyCredentialSlot>,
    pending: bool,
) -> Option<(acct_protocol::LoginSaveState, String)> {
    use acct_protocol::LoginSaveState::*;
    if !token.region_is_consistent() {
        return None;
    }
    let known_subject = token_sub(token);
    let sub = slot.map_or(known_subject.as_str(), |s| s.account_sub.as_str());
    let metadata = if token.auth_method.is_some() {
        token
    } else {
        slot.map_or(token, |s| &s.token_payload)
    };
    let route = match metadata.auth_method.as_ref() {
        Some(AuthMethod::Consumer) => "consumer",
        Some(method) if method.is_business() => "project",
        None if slot.is_some() || !vault.credentials.iter().any(|s| s.account_sub == sub) => {
            "unspecified"
        }
        _ => return None,
    };
    let project = if route == "project" {
        metadata
            .project_id
            .as_deref()
            .filter(|v| acct_protocol::valid_agy_project_id(v))?
    } else {
        ""
    };
    let key = refresh_hash(token);
    let state = if let Some(slot) = slot {
        if pending
            || vault.pending_refresh.contains_key(&key)
            || vault.switch_pending_conflict(slot)
        {
            PendingReauth
        } else if slot.health == CredentialHealth::Revoked
            || slot.refresh_hash != key
            || token.conflicts_with(&slot.token_payload)
            || token.region_conflicts_with(&slot.token_payload)
        {
            AccountOnly
        } else {
            Saved
        }
    } else {
        if sub.starts_with("unverified:")
            || token.id_token_email.is_empty()
            || vault.credentials.iter().any(|s| s.refresh_hash == key)
        {
            return None;
        }
        if vault.pending_refresh.contains_key(&key)
            || vault
                .pending_refresh
                .values()
                .any(|p| refresh_hash(p) == key)
            || vault.active.as_ref().is_some_and(|active| {
                active.refresh_hash == key || active.backed_up_refresh_hash == key
            })
            || vault.accounts.iter().any(|a| {
                (a.sub == sub
                    && (a.disabled
                        || a.status == AccountStatus::Revoked
                        || !same_name(&a.email, &token.id_token_email)))
                    || (a.sub != sub
                        && a.sub.starts_with("unverified:")
                        && same_name(&a.email, &token.id_token_email))
            })
            || email_shadowed_by_other_owner(vault, sub, &token.id_token_email)
            || (token.auth_method.is_some() && !token.confirmed_billing())
        {
            return None;
        }
        let overlaps: Vec<_> = vault
            .credentials
            .iter()
            .filter(|s| s.account_sub == sub && !s.token_payload.confirmed_distinct_route(token))
            .collect();
        // Missing or unknown route evidence cannot prove separation from a
        // revoked or pending authorization. Never revive or copy that grant.
        if overlaps
            .iter()
            .any(|s| s.health == CredentialHealth::Revoked || vault.switch_pending_conflict(s))
            || vault.pending_refresh.iter().any(|(source, pending)| {
                let pending_sub = token_sub(pending);
                let owned = pending_sub == sub
                    || (pending_sub.starts_with("unverified:")
                        && (pending.id_token_email.is_empty()
                            || same_name(&pending.id_token_email, &token.id_token_email)))
                    || vault.credentials.iter().any(|s| {
                        s.account_sub == sub
                            && (s.refresh_hash == *source
                                || s.refresh_hash == refresh_hash(pending))
                    });
                owned && !pending.confirmed_distinct_route(token)
            })
        {
            return None;
        }
        if overlaps.is_empty() {
            Unsaved
        } else {
            AccountOnly
        }
    };
    let binding = serde_json::to_string(&[
        "agy",
        sub,
        route,
        project,
        slot.map_or("", |s| s.credential_id.as_str()),
    ])
    .ok()?;
    Some((state, binding))
}

fn email_shadowed_by_other_owner(vault: &AgyVault, sub: &str, email: &str) -> bool {
    vault
        .accounts
        .iter()
        .any(|a| a.sub != sub && same_name(&a.alias, email))
        || vault.credentials.iter().any(|s| {
            s.account_sub != sub && s.selector.as_deref().is_some_and(|a| same_name(a, email))
        })
}

fn display_entries(
    vault: &AgyVault,
    live: live::Live,
    raw: Option<&[u8]>,
    paths: Option<&Paths>,
) -> Vec<AccountEntry> {
    let matching = live.account;
    let live_token = live.token;
    let mut entries: Vec<_> = vault
        .visible_accounts()
        .iter()
        .map(|account| {
            let active = matching
                .as_ref()
                .is_some_and(|live| live.alias == account.alias);
            let saved = vault.preferred_route(account);
            // Reauthorization can target a unique revoked slot or a newly
            // authorized saved grant even when it cannot supply quota identity.
            let reauth = reauth_slot(vault, &account.alias)
                .ok()
                .flatten()
                .filter(|slot| {
                    slot.account_sub == account.sub
                        && !slot.account_sub.starts_with("unverified:")
                        && slot.token_payload.auth_method.is_some()
                });
            let metadata = live_token
                .as_ref()
                .filter(|_| active)
                .or_else(|| saved.or(reauth).map(|slot| &slot.token_payload));
            let identity = if active {
                live.slot
                    .as_deref()
                    .and_then(|id| vault.slot(id))
                    .filter(|slot| {
                        slot.health != CredentialHealth::Revoked
                            && live_token
                                .as_ref()
                                .is_some_and(|token| refresh_hash(token) == slot.refresh_hash)
                    })
            } else {
                saved
            };
            // A saved grant for the exact active slot may have been replaced by
            // explicit reauthorization while the old shared login is still present.
            let pending = active
                && live
                    .slot
                    .as_deref()
                    .and_then(|id| vault.slot(id))
                    .zip(live_token.as_ref())
                    .is_some_and(|(slot, token)| {
                        vault.active.as_ref().is_some_and(|active| {
                            active.credential_id == slot.credential_id
                                && active.backed_up_refresh_hash == refresh_hash(token)
                                && slot.refresh_hash != active.backed_up_refresh_hash
                        })
                    });
            let mut row = account_entry(
                &account.alias,
                Some(&account.email),
                active,
                metadata,
                identity.map(|slot| slot.credential_id.clone()),
                reauth.map(|slot| slot.credential_id.clone()),
                pending,
            );
            if active {
                if let Some((state, binding)) = live_token.as_ref().and_then(|token| {
                    capture_info(
                        vault,
                        token,
                        live.slot.as_deref().and_then(|id| vault.slot(id)),
                        pending,
                    )
                }) {
                    row.login_save_state = Some(state);
                    row.login_save_binding = Some(binding);
                }
            }
            row
        })
        .collect();
    if raw.is_some() && matching.is_none() {
        let parsed = live_token;
        let email = parsed
            .as_ref()
            .map(|token| token.id_token_email.as_str())
            .filter(|email| !email.is_empty());
        let mut row = account_entry("active", email, true, parsed.as_ref(), None, None, false);
        if let Some((state, binding)) = parsed
            .as_ref()
            .and_then(|token| capture_info(vault, token, None, false))
        {
            row.login_save_state = Some(state);
            row.login_save_binding = Some(binding);
        }
        entries.push(row);
    }
    for row in &mut entries {
        if matches!(row.auth_method.as_deref(), Some("business" | "gcp")) {
            row.project_name = row
                .project_id
                .as_ref()
                .and_then(|id| vault.project_notes.get(id))
                .filter(|note| acct_protocol::valid_agy_project_note(note))
                .cloned();
        }
        if let (Some(state), Some(logical)) = (row.login_save_state, row.login_save_binding.take())
        {
            row.login_save_binding = paths
                .zip(raw)
                .and_then(|(paths, raw)| scoped_capture(paths, vault, raw, &logical, state));
        }
    }
    entries
}

fn scoped_capture(
    paths: &Paths,
    vault: &AgyVault,
    raw: &[u8],
    logical: &str,
    state: acct_protocol::LoginSaveState,
) -> Option<String> {
    let token = parse_cli_token(raw).ok()?;
    let saved = vault
        .active_slot(raw, &token)
        .map(|s| encode_json(&s.token_payload))
        .transpose()
        .ok()?;
    crate::app::login_save_binding(
        &paths.gemini_dir(),
        &paths.data_dir,
        raw,
        saved.as_deref(),
        &[logical],
        state,
    )
}

fn account_entry(
    alias: &str,
    email: Option<&str>,
    active: bool,
    metadata: Option<&AgyOAuthTokenFile>,
    quota_identity: Option<String>,
    reauth_identity: Option<String>,
    reauth_pending: bool,
) -> AccountEntry {
    AccountEntry {
        provider: AccountProvider::Agy,
        alias: alias.into(),
        quota_identity,
        reauth_identity,
        reauth_pending: reauth_pending.then_some(true),
        login_save_state: None,
        login_save_binding: None,
        scope: None,
        codex_home: None,
        email: email.filter(|email| !email.is_empty()).map(str::to_owned),
        active,
        auth_method: metadata.and_then(|token| token.auth_method_str().map(str::to_owned)),
        project_id: metadata.and_then(|token| token.project_id.clone()),
        project_name: None,
        location: metadata
            .and_then(AgyOAuthTokenFile::effective_location)
            .map(str::to_owned),
        user_tier: metadata.and_then(|token| token.user_tier.clone()),
    }
}

fn action_data(action: AccountAction, alias: impl Into<String>) -> AccountActionData {
    AccountActionData {
        action,
        provider: AccountProvider::Agy,
        alias: alias.into(),
        scope: None,
        previous_alias: None,
        imported_aliases: None,
        login_identity: None,
        verified: None,
        action_required: None,
        action_url: None,
        action_email: None,
    }
}

pub(crate) fn save_if_new(paths: &Paths) -> Result<Option<String>, CoreError> {
    save_if_new_with(paths, || read_active_token(paths))
}

fn save_if_new_with(
    paths: &Paths,
    read: impl Fn() -> Result<Option<Vec<u8>>, CoreError>,
) -> Result<Option<String>, CoreError> {
    let store = AgyStore::new(paths);
    let _lock = match store.lock_clear() {
        Err(CoreError::PreflightBlocked {
            message,
            details: None,
        }) if message == "Another account operation is already running" => return Ok(None),
        result => result?,
    };
    let native = match native_lease(paths, SharedNativeScope::Snapshot, true) {
        Err(CoreError::PreflightBlocked {
            message,
            details: None,
        }) if message == "Another account operation is already running" => return Ok(None),
        result => result?,
    };
    native.require_clear()?;
    let Some(raw) = read()? else {
        return Ok(None);
    };
    let token = parse_cli_token(&raw)?;
    let mut vault = store.load()?;
    let sub = token_sub(&token);
    if !token.confirmed_billing()
        || vault
            .accounts
            .iter()
            .any(|a| a.sub != sub && same_name(&a.email, &token.id_token_email))
        || !matches!(
            capture_info(&vault, &token, vault.active_slot(&raw, &token), false),
            Some((acct_protocol::LoginSaveState::Unsaved, _))
        )
    {
        return Ok(None);
    }
    let alias = register(&mut vault, token, None, CredentialSource::DeviceCapture)?;
    if read()?.as_ref() != Some(&raw) {
        return Ok(None);
    }
    store.save(&vault)?;
    Ok(Some(alias))
}

pub fn save(paths: &Paths, alias: &str) -> Result<AccountActionData, CoreError> {
    let store = AgyStore::new(paths);
    let _lock = store.lock_clear()?;
    let native = native_lease(paths, SharedNativeScope::Snapshot, true)?;
    native.require_clear()?;
    #[cfg(unix)]
    let observed = unix_layout::Sources::read(&paths.gemini_dir())?;
    #[cfg(unix)]
    let selected = observed.selected()?;
    #[cfg(windows)]
    let selected = read_active_token(paths)?;
    let raw = selected.ok_or_else(|| {
        CoreError::CredentialInvalid("No active AGY credentials were found".into())
    })?;
    save_live_with(&store, &raw, alias, || {
        #[cfg(unix)]
        {
            let latest = unix_layout::Sources::read(&paths.gemini_dir())?;
            Ok(latest.layout == observed.layout
                && latest.selected()?.as_deref() == Some(raw.as_slice()))
        }
        #[cfg(windows)]
        {
            Ok(read_active_token(paths)?.as_deref() == Some(raw.as_slice()))
        }
    })
}

pub(crate) fn save_checked(
    paths: &Paths,
    alias: &str,
    expected: &str,
) -> Result<AccountActionData, CoreError> {
    save_checked_with(paths, alias, expected, || read_active_token(paths))
}

fn save_checked_with(
    paths: &Paths,
    alias: &str,
    expected: &str,
    read: impl Fn() -> Result<Option<Vec<u8>>, CoreError>,
) -> Result<AccountActionData, CoreError> {
    let store = AgyStore::new(paths);
    let _lock = store.lock_clear()?;
    let native = native_lease(paths, SharedNativeScope::Snapshot, true)?;
    native.require_clear()?;
    let raw = read()?.ok_or_else(|| CoreError::blocked("No active AGY login"))?;
    let vault = store.load()?;
    let token = parse_cli_token(&raw)?;
    // Existing or ambiguous slots never become a new capture. A changed/old login is
    // not consent to replace a newer, independently authorized grant.
    let capture = capture_info(&vault, &token, vault.active_slot(&raw, &token), false);
    if !matches!(capture, Some((state @ acct_protocol::LoginSaveState::Unsaved, ref logical))
        if scoped_capture(paths, &vault, &raw, logical, state).as_deref() == Some(expected))
        || read()?.as_ref() != Some(&raw)
    {
        return Err(CoreError::blocked(
            "The AGY login or its saved record changed; refresh before saving",
        ));
    }
    save_live_with(&store, &raw, alias, || Ok(read()?.as_ref() == Some(&raw)))
}

#[cfg(test)]
fn save_live(
    store: &AgyStore<'_>,
    raw: &[u8],
    alias: &str,
) -> Result<AccountActionData, CoreError> {
    save_live_with(store, raw, alias, || Ok(true))
}

fn save_live_with(
    store: &AgyStore<'_>,
    raw: &[u8],
    alias: &str,
    still_current: impl FnOnce() -> Result<bool, CoreError>,
) -> Result<AccountActionData, CoreError> {
    let token = parse_cli_token(raw)?;
    let mut vault = store.load()?;
    let found = vault.active_slot(raw, &token);
    let capture = capture_info(&vault, &token, found, false);
    let sub = found.map_or_else(|| token_sub(&token), |slot| slot.account_sub.clone());
    if let Some(slot) = found {
        let owner = vault
            .accounts
            .iter()
            .find(|a| a.sub == slot.account_sub)
            .ok_or(CoreError::AgyIdentityMismatch)?;
        if !matches!(capture, Some((acct_protocol::LoginSaveState::Saved, _)))
            || owner.disabled
            || owner.status == AccountStatus::Revoked
            || !same_name(slot.alias(owner), alias)
        {
            return Err(CoreError::blocked("The AGY login is already saved, ambiguous or awaiting authorization; keep the existing slot and resolve the account before saving"));
        }
    } else if !matches!(capture, Some((acct_protocol::LoginSaveState::Unsaved, _))) {
        return Err(CoreError::blocked("The current AGY identity or independent billing route could not be confirmed; no saved credential was changed"));
    }
    if vault
        .accounts
        .iter()
        .any(|a| a.sub != sub && same_name(&a.email, alias))
    {
        return Err(CoreError::blocked(
            "The selected AGY alias overlaps another saved account email; choose a distinct alias",
        ));
    }
    let outgoing = found.map(|slot| slot.credential_id.clone());
    let _idle = outgoing
        .as_deref()
        .map(|id| store.check_slot_idle(id))
        .transpose()?;
    vault.ensure_account(&sub, &token.id_token_email, None, None)?;
    let id = vault.archive_outgoing_slot(&sub, outgoing.as_deref(), token.clone())?;
    vault.name_route(&id, Some(alias))?;
    vault.active = vault
        .slot(&id)
        .map(|slot| ActiveAgyRecord::new(slot, &token, raw));
    if !still_current()? {
        return Err(CoreError::blocked(
            "The AGY login changed before saving; refresh and try again",
        ));
    }
    store.save(&vault)?;
    Ok(action_data(AccountAction::Save, alias))
}

pub fn import(
    paths: &Paths,
    source_path: &Path,
    alias: Option<&str>,
) -> Result<AccountActionData, CoreError> {
    let store = AgyStore::new(paths);
    let _lock = store.lock_clear()?;
    let source = resolved_path(source_path)?;
    let mut vault = store.load()?;
    let aliases = if source.is_dir() {
        import_tools(&mut vault, &source, alias)?
    } else {
        let raw = read_bytes(&source, false)?.expect("required import file");
        import_file(&mut vault, &raw, alias)?
    };
    store.save(&vault)?;
    let mut data = action_data(AccountAction::Import, aliases.join(", "));
    data.imported_aliases = Some(aliases);
    Ok(data)
}

fn import_file(
    vault: &mut AgyVault,
    raw: &[u8],
    alias: Option<&str>,
) -> Result<Vec<String>, CoreError> {
    let value: Value = decode_json(raw, "AGY token file")
        .map_err(|_| CoreError::CredentialInvalid("Invalid AGY token file".into()))?;
    let Some(entries) = value.as_array() else {
        return register(
            vault,
            parse_cli_token_value(&value)?,
            alias,
            CredentialSource::DeviceCapture,
        )
        .map(|alias| vec![alias]);
    };
    let mut imported = BTreeMap::new();
    for (index, entry) in entries.iter().enumerate() {
        let token = text(&entry["email"]).and_then(|email| {
            normalized_token(
                email,
                text(&entry["id_token"]),
                entry,
                None,
                entry,
                BTreeMap::new(),
            )
        });
        let token = token.ok_or_else(|| {
            CoreError::CredentialInvalid(format!(
                "Antigravity Tools export entry {} requires an email and refresh token",
                index + 1
            ))
        })?;
        import_tools_account(
            vault,
            &mut imported,
            token,
            text(&entry["sub"]),
            None,
            entry,
        )?;
    }
    finish_tools_import(vault, imported, alias)
}

/// Merge saved slots without replacing the live selection, local aliases or
/// pending token rotations. Credential IDs are local bindings to managed homes.
#[cfg(test)]
pub(crate) fn restore_missing(
    vault: &mut AgyVault,
    accounts: Vec<AgyAccount>,
    credentials: Vec<AgyCredentialSlot>,
) -> Result<usize, CoreError> {
    Ok(
        backup_restore::restore_missing_detailed(vault, accounts, credentials, true)?
            .into_iter()
            .filter(|r| r.decision == acct_protocol::BackupItemDecision::Restored)
            .count(),
    )
}

fn register(
    vault: &mut AgyVault,
    token: AgyOAuthTokenFile,
    alias: Option<&str>,
    source: CredentialSource,
) -> Result<String, CoreError> {
    if !token.region_is_consistent() {
        return Err(CoreError::AgyIdentityMismatch);
    }
    let sub = token_sub(&token);
    vault.ensure_account(&sub, &token.id_token_email, None, None)?;
    let hash = refresh_hash(&token);
    let matched = vault.matching_slot(Some(&sub), &hash).or_else(|| {
        let pending = vault.pending_refresh.get(&hash)?;
        vault.matching_slot(Some(&sub), &refresh_hash(pending))
    });
    let id = match matched {
        Some(slot)
            if token.conflicts_with(&slot.token_payload)
                || token.region_conflicts_with(&slot.token_payload) =>
        {
            return Err(CoreError::AgyIdentityMismatch)
        }
        Some(slot) => slot.credential_id.clone(),
        None => vault.add_slot(&sub, token, source),
    };
    vault.name_route(&id, alias)
}

fn tools_json(root: &Path, path: &Path) -> Result<Value, CoreError> {
    reject_reparse_or_symlink(path)?;
    let path = resolved_path(path)?;
    if !within(&path, root) {
        return Err(CoreError::blocked(
            "Antigravity Tools account path escapes the import directory",
        ));
    }
    decode_json(
        &read_bytes(&path, false)?.expect("required import file"),
        "Antigravity Tools export",
    )
}

fn tools_expiry(value: &Value) -> Option<String> {
    let time = if let Some(epoch) = integer(value) {
        if epoch.unsigned_abs() >= 100_000_000_000 {
            DateTime::from_timestamp_millis(epoch)?
        } else {
            DateTime::from_timestamp(epoch, 0)?
        }
    } else {
        DateTime::parse_from_rfc3339(text(value)?).ok()?.to_utc()
    };
    Some(time.to_rfc3339_opts(SecondsFormat::AutoSi, true))
}

fn import_tools(
    vault: &mut AgyVault,
    root: &Path,
    alias: Option<&str>,
) -> Result<Vec<String>, CoreError> {
    let index = tools_json(root, &root.join("accounts.json"))?;
    let entries = index["accounts"].as_array().ok_or_else(|| {
        CoreError::InvalidConfig("Invalid Antigravity Tools account index".into())
    })?;
    let mut imported = BTreeMap::new();
    for entry in entries {
        let id = entry["id"]
            .as_str()
            .filter(|id| {
                !id.is_empty()
                    && id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            })
            .ok_or_else(|| {
                CoreError::InvalidConfig("Invalid Antigravity Tools account ID".into())
            })?;
        let item = tools_json(root, &root.join("accounts").join(format!("{id}.json")))?;
        let Some(email) = text(&item["email"]) else {
            continue;
        };
        let fields = &item["token"];
        let id_token = text(&fields["id_token"]).or_else(|| text(&item["id_token"]));
        let expiry =
            tools_expiry(&fields["expiry_timestamp"]).or_else(|| tools_expiry(&fields["expiry"]));
        // Antigravity Tools exports are not AGY token files, so their unrelated
        // top-level keys stay in the export.
        let Some(token) = normalized_token(email, id_token, fields, expiry, &item, BTreeMap::new())
        else {
            continue;
        };
        import_tools_account(
            vault,
            &mut imported,
            token,
            text(&item["sub"]).or_else(|| text(&fields["sub"])),
            text(&item["name"]).or_else(|| text(&entry["name"])),
            &item,
        )?;
    }
    finish_tools_import(vault, imported, alias)
}

fn import_tools_account(
    vault: &mut AgyVault,
    imported: &mut BTreeMap<String, String>,
    token: AgyOAuthTokenFile,
    subject: Option<&str>,
    name: Option<&str>,
    item: &Value,
) -> Result<(), CoreError> {
    let email = &token.id_token_email;
    let hash = refresh_hash(&token);
    let existing = vault.matching_slot(None, &hash).or_else(|| {
        let pending = vault.pending_refresh.get(&hash)?;
        vault.matching_slot(None, &refresh_hash(pending))
    });
    let add_slot = existing.is_none();
    let known_sub = existing.map(|slot| slot.account_sub.clone()).or_else(|| {
        token
            .id_token
            .as_deref()
            .and_then(extract_jwt_sub)
            .or_else(|| subject.map(str::to_owned))
    });
    let sub = match known_sub {
        Some(sub) => sub,
        None => vault
            .unique_account_by_email(
                email,
                "Antigravity Tools export email matches multiple AGY accounts. Import with a subject or a matching credential",
            )?
            .map_or_else(|| unverified_sub(email), |account| account.sub.clone()),
    };
    let account = vault.ensure_account(&sub, email, None, name)?;
    account.disabled |= item["disabled"].as_bool().unwrap_or_default();
    if item["validation_blocked"] == true || item["banned"] == true {
        account.status = AccountStatus::ValidationRequired;
    }
    imported.insert(sub.clone(), account.alias.clone());
    if add_slot {
        vault.add_slot(&sub, token, CredentialSource::AntigravityTools);
    }
    Ok(())
}

fn finish_tools_import(
    vault: &mut AgyVault,
    imported: BTreeMap<String, String>,
    alias: Option<&str>,
) -> Result<Vec<String>, CoreError> {
    if imported.is_empty() {
        return Err(CoreError::CredentialInvalid(
            "Antigravity Tools export has no usable credentials".into(),
        ));
    }
    if alias.is_some() && imported.len() > 1 {
        return Err(CoreError::InvalidArgs(
            "A multi-account AGY import cannot have a single alias".into(),
        ));
    }
    if let (Some(alias), 1) = (alias, imported.len()) {
        let sub = imported.first_key_value().expect("one imported account").0;
        vault.check_alias(alias, sub)?;
        if let Some(account) = vault
            .accounts
            .iter_mut()
            .find(|account| account.sub == *sub)
        {
            account.alias = alias.into();
        }
        return Ok(vec![alias.into()]);
    }
    Ok(imported.into_values().collect())
}

pub fn rename(paths: &Paths, old: &str, new: &str) -> Result<AccountActionData, CoreError> {
    let store = AgyStore::new(paths);
    let _lock = store.lock_clear()?;
    let mut vault = store.load()?;
    let account = vault.select_account(old)?;
    let selector = vault.named_slot(old).and_then(|s| s.selector.clone());
    for slot in vault
        .credentials
        .iter()
        .filter(|s| s.account_sub == account.sub && s.selector == selector)
    {
        let _idle = store.check_slot_idle(&slot.credential_id)?;
    }
    let (sub, email, old_alias) = (
        account.sub.clone(),
        account.email.clone(),
        account.alias.clone(),
    );
    let _jobs_lock = headless::lock_jobs(&paths.data_dir)?;
    let jobs_before = headless::load_jobs(&paths.data_dir)?;
    let mut jobs = jobs_before.clone();
    for binding in jobs
        .values_mut()
        .filter(|binding| binding_belongs_to_account(binding, &vault, &sub, &old_alias))
    {
        binding.alias = new.into();
    }
    if selector.is_some() {
        let id = vault.named_slot(old).unwrap().credential_id.clone();
        vault.name_route(&id, Some(new))?;
    } else {
        vault.ensure_account(&sub, &email, Some(new), None)?;
    }
    save_with_jobs(&store, &vault, &jobs_before, &jobs)?;
    let mut action = action_data(AccountAction::Rename, new);
    action.previous_alias = Some(old_alias);
    Ok(action)
}

pub fn remove(paths: &Paths, alias: &str) -> Result<AccountActionData, CoreError> {
    let store = AgyStore::new(paths);
    let _lock = store.lock_clear()?;
    let mut vault = store.load()?;
    let account = vault.select_account(alias)?;
    let selector = vault.named_slot(alias).and_then(|s| s.selector.clone());
    let (sub, alias) = (account.sub.clone(), account.alias.clone());
    let _jobs_lock = headless::lock_jobs(&paths.data_dir)?;
    let jobs_before = headless::load_jobs(&paths.data_dir)?;
    let mut jobs = jobs_before.clone();
    jobs.retain(|_, binding| !binding_belongs_to_account(binding, &vault, &sub, &alias));
    // Restrict home retirement and pending-token removal to this billing route.
    let mut retired = vault.clone();
    retired
        .credentials
        .retain(|slot| slot.account_sub == sub && slot.selector == selector);
    let _home_locks = retire_account_homes(paths, &retired, &account, &jobs_before)?;
    vault.pending_refresh.retain(|source, token| {
        let hash = refresh_hash(token);
        !retired
            .credentials
            .iter()
            .any(|slot| &slot.refresh_hash == source || slot.refresh_hash == hash)
    });
    vault
        .credentials
        .retain(|slot| retired.slot(&slot.credential_id).is_none());
    if vault
        .active
        .as_ref()
        .is_some_and(|active| retired.slot(&active.credential_id).is_some())
    {
        vault.active = None;
    }
    if let Some(remaining) = vault
        .credentials
        .iter()
        .find(|slot| slot.account_sub == sub)
    {
        if selector.is_none() {
            let replacement = remaining
                .selector
                .clone()
                .ok_or_else(|| CoreError::blocked("Missing AGY route name"))?;
            for slot in vault.credentials.iter_mut().filter(|slot| {
                slot.account_sub == sub && slot.selector.as_ref() == Some(&replacement)
            }) {
                slot.selector = None;
            }
            vault.ensure_account(&sub, &account.email, Some(&replacement), None)?;
        }
        vault.update_status(&sub);
    } else {
        vault.accounts.retain(|account| account.sub != sub);
    }
    save_with_jobs(&store, &vault, &jobs_before, &jobs)?;
    Ok(action_data(AccountAction::Remove, alias))
}

fn retire_account_homes(
    paths: &Paths,
    vault: &AgyVault,
    account: &AgyAccount,
    jobs: &BTreeMap<String, JobBinding>,
) -> Result<Vec<OperationLock>, CoreError> {
    let configured_root = paths.agy_homes_dir();
    reject_reparse_or_symlink(&configured_root)?;
    if !configured_root.try_exists()? {
        return Ok(Vec::new());
    }
    let root = configured_root.canonicalize()?;
    let mut locks = Vec::new();
    let mut homes = BTreeMap::new();
    for slot in vault
        .credentials
        .iter()
        .filter(|slot| slot.account_sub == account.sub)
    {
        locks.push(lock_run_home(&root, &slot.credential_id)?);
        let home = resolve_run_home(&root, &managed_home_name(&slot.credential_id))?;
        require_run_finished(&home)?;
        locks.extend(lock_present_conversations(&home)?);
        homes.insert(home, true);
    }

    let mut explicit_legacy = BTreeSet::from([legacy_home_name(&account.alias, &account.sub)]);
    explicit_legacy.extend(
        jobs.values()
            .filter(|binding| {
                binding_belongs_to_account(binding, vault, &account.sub, &account.alias)
            })
            .filter_map(|binding| bound_home_leaf(&binding.home_dir, &configured_root, &root).ok()),
    );
    for leaf in &explicit_legacy {
        if !valid_home_leaf(leaf) || is_managed_home_name(leaf) {
            continue;
        }
        let home = resolve_run_home(&root, leaf)?;
        if legacy_slot(vault, &home)?.is_some_and(|slot| slot.account_sub == account.sub) {
            homes.insert(home, true);
        } else {
            #[cfg(unix)]
            let empty = unix_layout::Sources::read(&home)?.layout.is_none();
            #[cfg(windows)]
            let empty = !home.join(TOKEN_PATH).try_exists()?;
            if empty {
                // A retry may find an empty directory after the token was removed.
                homes.insert(home, false);
            }
        }
    }
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(leaf) = name.to_str() else {
            continue;
        };
        if explicit_legacy.contains(leaf) || !valid_home_leaf(leaf) || is_managed_home_name(leaf) {
            continue;
        }
        if !fs::symlink_metadata(entry.path())
            .is_ok_and(|meta| meta.is_dir() && !meta.file_type().is_symlink())
        {
            continue;
        }
        let Ok(home) = resolve_run_home(&root, leaf) else {
            continue;
        };
        if let Ok(Some(slot)) = legacy_slot(vault, &home) {
            if slot.account_sub == account.sub {
                homes.insert(home, true);
            }
        }
    }

    #[cfg(unix)]
    for home in homes.keys() {
        let sources = unix_layout::Sources::read(home)?;
        if sources.desktop.is_some() {
            return Err(CoreError::blocked("An isolated AGY home contains a desktop credential source; preserve it before retiring the account"));
        }
    }
    for (home, remove_token) in homes {
        remove_managed_home(&home, remove_token).map_err(|error| {
            CoreError::blocked(format!(
                "Could not retire the AGY home at {}. Correct the filesystem error and retry account removal. {error}",
                home.display()
            ))
        })?;
    }
    Ok(locks)
}

fn binding_belongs_to_account(
    binding: &JobBinding,
    vault: &AgyVault,
    sub: &str,
    alias: &str,
) -> bool {
    binding.provider == AccountProvider::Agy
        && if let Some(id) = &binding.credential_id {
            vault.slot(id).is_some_and(|slot| {
                slot.account_sub == sub
                    && vault
                        .accounts
                        .iter()
                        .any(|account| account.sub == sub && same_name(slot.alias(account), alias))
            })
        } else if let Some(bound_sub) = &binding.sub {
            bound_sub == sub
                && (same_name(&binding.alias, alias)
                    || !vault
                        .credentials
                        .iter()
                        .any(|slot| slot.account_sub == sub && slot.selector.is_some()))
        } else {
            same_name(&binding.alias, alias)
        }
}

/// The caller holds both the operation and jobs locks.
fn save_with_jobs(
    store: &AgyStore<'_>,
    vault: &AgyVault,
    jobs_before: &BTreeMap<String, JobBinding>,
    jobs: &BTreeMap<String, JobBinding>,
) -> Result<(), CoreError> {
    if jobs == jobs_before {
        return store.save(vault);
    }
    let data = &store.paths.data_dir;
    headless::store_jobs(data, jobs)?;
    if let Err(error) = store.save(vault) {
        headless::store_jobs(data, jobs_before)?;
        return Err(error);
    }
    Ok(())
}

fn remove_managed_home(home: &Path, remove_token: bool) -> Result<(), CoreError> {
    #[cfg(windows)]
    require_unified_isolated_profile(home)?;
    #[cfg(unix)]
    let token = {
        let sources = unix_layout::Sources::read(home)?;
        if sources.desktop.is_some() {
            return Err(CoreError::blocked("An isolated AGY home contains a desktop credential source; preserve it for local review before retiring the home"));
        }
        home.join(sources.layout.unwrap_or(UnixLayout::Legacy).cli())
    };
    #[cfg(windows)]
    let token = home.join(TOKEN_PATH);
    if remove_token {
        match remove_file(&token) {
            Err(CoreError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {}
            result => result?,
        }
    }
    for dir in [token.parent().expect("the token has a parent"), home] {
        reject_reparse_or_symlink(dir)?;
        match fs::remove_dir(dir) {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::NotFound
                ) => {}
            result => result?,
        }
    }
    Ok(())
}

pub trait AgyCliRunner {
    fn refresh(&self, gemini_dir: &Path) -> Result<(), CoreError>;

    #[cfg(any(unix, test))]
    fn unix_layout(&self, paths: &Paths) -> Result<UnixLayout, CoreError> {
        #[cfg(test)]
        {
            unix_layout::choose_layout(&paths.gemini_dir(), "1.5.27")
        }
        #[cfg(not(test))]
        {
            let _ = paths;
            Err(CoreError::blocked(
                "This runner has not established its native AGY credential layout",
            ))
        }
    }

    /// A runner may explicitly establish that its supported native version
    /// can write either layout in a private profile. A layout alone is not
    /// evidence of that capability.
    #[cfg(any(unix, test))]
    fn unix_refresh_layout(&self, paths: &Paths) -> Result<(UnixLayout, bool), CoreError> {
        Ok((self.unix_layout(paths)?, false))
    }

    // Linux switch tests also run on Windows. Their synthetic runner opts
    // into the Unix layout; ordinary Windows native runs are unchanged.
    #[cfg(all(windows, test))]
    fn simulate_unix_layout(&self) -> bool {
        false
    }

    /// Interactive login. Runners that only verify credentials keep this unimplemented.
    fn login(&self, _gemini_dir: &Path, _json: bool) -> Result<(), CoreError> {
        Err(CoreError::NotImplemented(
            "This AGY runner cannot run an interactive login".into(),
        ))
    }

    /// Only the native runner selects a specific onboarding entry point. Test
    /// runners can supply provider receipts without starting a native client.
    fn login_billing(
        &self,
        dir: &Path,
        json: bool,
        _billing: Option<&AgyLoginBilling>,
    ) -> Result<(), CoreError> {
        self.login(dir, json)
    }

    fn login_with_manual_code(
        &self,
        dir: &Path,
        json: bool,
        billing: Option<&AgyLoginBilling>,
        manual_code: bool,
    ) -> Result<(), CoreError> {
        if manual_code {
            Err(CoreError::NotImplemented(
                "This AGY runner does not support manual-code login".into(),
            ))
        } else {
            self.login_billing(dir, json, billing)
        }
    }
}

#[cfg(any(unix, test))]
fn runner_unix_layout(
    runner: &dyn AgyCliRunner,
    paths: &Paths,
) -> Result<Option<UnixLayout>, CoreError> {
    #[cfg(unix)]
    return runner.unix_layout(paths).map(Some);
    #[cfg(all(windows, test))]
    if runner.simulate_unix_layout() {
        runner.unix_layout(paths).map(Some)
    } else {
        Ok(None)
    }
}

pub trait UserInfoClient {
    fn userinfo(&self, access_token: &str) -> Result<AgyIdentity, CoreError>;
}

pub struct AgyIdentity {
    pub email: String,
    pub sub: String,
}

pub struct GoogleUserInfo;

impl UserInfoClient for GoogleUserInfo {
    fn userinfo(&self, access_token: &str) -> Result<AgyIdentity, CoreError> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(15)))
            .max_redirects(0)
            .build()
            .into();
        let mut response = agent
            .get("https://www.googleapis.com/oauth2/v3/userinfo")
            .header("Authorization", format!("Bearer {access_token}"))
            .call()
            .map_err(|error| match error {
                ureq::Error::StatusCode(code) => {
                    CoreError::CommandFailed(format!("Google userinfo returned HTTP {code}"))
                }
                _ => CoreError::CommandFailed("Google userinfo request failed".into()),
            })?;
        if response.status() != 200 {
            return Err(CoreError::CommandFailed(format!(
                "Google userinfo returned HTTP {}",
                response.status().as_u16()
            )));
        }
        let value: Value = response
            .body_mut()
            .with_config()
            .limit(65_536)
            .read_json()
            .map_err(|_| CoreError::CommandFailed("Invalid Google userinfo response".into()))?;
        if let (Some(email), Some(sub), Some(true)) = (
            text(&value["email"]),
            text(&value["sub"]),
            value["email_verified"].as_bool(),
        ) {
            return Ok(AgyIdentity {
                email: email.into(),
                sub: sub.into(),
            });
        }
        Err(CoreError::CommandFailed(
            "Google userinfo did not return a verified email and subject".into(),
        ))
    }
}

pub(crate) struct NativeAgyRunner<'a> {
    pub(crate) binary: &'a Path,
}

impl AgyCliRunner for NativeAgyRunner<'_> {
    #[cfg(unix)]
    fn unix_layout(&self, paths: &Paths) -> Result<UnixLayout, CoreError> {
        let version = super::quota::detected_version(self.binary, 3)?;
        unix_layout::choose_layout(&paths.gemini_dir(), &version)
    }

    #[cfg(unix)]
    fn unix_refresh_layout(&self, paths: &Paths) -> Result<(UnixLayout, bool), CoreError> {
        let version = super::quota::detected_version(self.binary, 3)?;
        Ok((
            unix_layout::choose_layout(&paths.gemini_dir(), &version)?,
            unix_layout::alternate_isolated_layout_supported(&version),
        ))
    }

    fn refresh(&self, gemini_dir: &Path) -> Result<(), CoreError> {
        let mut command = isolated_command(self.binary, gemini_dir);
        command.arg("models");
        let (success, stdout, stderr, tree_ok) = crate::process::output_with_stderr_evidenced(
            &mut command,
            "AGY credential refresh",
            60,
        )?;
        let json = serde_json::from_slice(&stdout).ok();
        if let Some(error) = classify_account_action(&stdout, &stderr, json.as_ref()) {
            return Err(error);
        }
        if success {
            // The caller also requires newly written credentials and verifies the subject.
            return if tree_ok {
                Ok(())
            } else {
                Err(CoreError::RecoveryRequired(
                    "AGY exited, but its native refresh process tree did not confirm successful completion".into(),
                ))
            };
        }
        if invalid_grant(&stdout) || invalid_grant(&stderr) {
            return Err(CoreError::CredentialInvalid(
                "AGY rejected the refresh token".into(),
            ));
        }
        Err(CoreError::CommandFailed(
            "AGY could not refresh the credential".into(),
        ))
    }

    fn login(&self, gemini_dir: &Path, json: bool) -> Result<(), CoreError> {
        let mut command = isolated_command(self.binary, gemini_dir);
        command.arg("login");
        match headless::login_command_for(&mut command, json) {
            Err(CoreError::LoginProviderExit) if read_login_token(gemini_dir)?.is_some() => {
                #[cfg(unix)]
                {
                    let version = super::quota::detected_version(self.binary, 3)?;
                    unix_layout::choose_layout(gemini_dir, &version)?;
                }
                // A failed post-login step is recoverable only if the same private
                // profile independently reports a completed native sign-in.
                let mut status = isolated_command(self.binary, gemini_dir);
                status.args(["login", "--status"]);
                match crate::process::output_with_stderr(&mut status, "AGY login status", 3) {
                    Ok((true, _, _)) => Ok(()),
                    _ => Err(CoreError::LoginProviderExit),
                }
            }
            result => result,
        }
    }

    fn login_billing(
        &self,
        dir: &Path,
        json: bool,
        billing: Option<&AgyLoginBilling>,
    ) -> Result<(), CoreError> {
        if !matches!(billing, Some(AgyLoginBilling::Gcp { .. })) {
            return self.login(dir, json);
        }
        use std::io::IsTerminal;
        if json || !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return login_selection_error(
                "agy_login_terminal_required",
                "Google Cloud project login requires a visible interactive terminal",
            );
        }
        // The documented interactive CLI exposes plan/project selection. The
        // standalone login subcommand has no documented project selector.
        eprintln!("If the native Google login offers a Google Cloud project plan, select the intended project and region, then /exit without sending a task. Some releases automatically select a single personal plan and do not expose the project chooser. If so, use the native Antigravity desktop account chooser / Connect over SSH, then save that device's existing login; LoginFerry will not accept a mismatched authorization.");
        // Linux 1.6.4 evidence confirms a single-plan OAuth path may ignore
        // stored GCP prefill. Do not imply the settings can force that chooser.
        #[cfg(unix)]
        let can_prefill = super::quota::detected_version(self.binary, 3)
            .is_ok_and(|v| unix_layout::verified_version_layout(&v) == Some(UnixLayout::Legacy));
        #[cfg(windows)]
        let can_prefill = true;
        if let Some(billing) = billing.filter(|_| can_prefill) {
            login_coordination::write_project_prefill(dir, billing)?;
        }
        headless::login_command_for(&mut project_login_command(self.binary, dir), false)
    }

    fn login_with_manual_code(
        &self,
        dir: &Path,
        json: bool,
        billing: Option<&AgyLoginBilling>,
        manual_code: bool,
    ) -> Result<(), CoreError> {
        if !manual_code {
            return self.login_billing(dir, json, billing);
        }
        use std::io::IsTerminal;
        if json
            || matches!(billing, Some(AgyLoginBilling::Gcp { .. }))
            || !io::stdin().is_terminal()
            || !io::stdout().is_terminal()
        {
            return Err(CoreError::InvalidArgs("Manual-code AGY login requires an interactive terminal and ordinary Google subscription authorization".into()));
        }
        // Native help is read from this same binary, in the fresh isolated
        // profile. Do not guess flags or launch a fallback authorization.
        super::quota::version(self.binary, 3)?;
        let mut help = isolated_command(self.binary, dir);
        help.args(["login", "--help"]);
        let (ok, stdout, stderr) =
            crate::process::output_with_stderr(&mut help, "AGY login help", 3)?;
        let supports = |raw: &[u8]| {
            String::from_utf8_lossy(raw).split_whitespace().any(|word| {
                word.trim_matches(|c: char| matches!(c, ',' | '[' | ']')) == "--no-browser"
            })
        };
        if !ok || !(supports(&stdout) || supports(&stderr)) {
            return Err(CoreError::blocked("The installed AGY login help does not confirm --no-browser; no authorization was started"));
        }
        let mut command = isolated_command(self.binary, dir);
        command.args(["login", "--no-browser"]);
        headless::login_command_for(&mut command, false)
    }
}

/// Keep full onboarding isolated from the installed shared CLI daemon and
/// explicitly disable alternative API/ADC authentication in this child only.
fn project_login_command(binary: &Path, dir: &Path) -> std::process::Command {
    let mut command = isolated_command(binary, dir);
    command.arg("--no-server");

    command
}

/// Managed native OAuth must not silently select ambient ADC or API keys.
fn clear_alternative_auth(command: &mut std::process::Command) {
    for name in [
        "AGY_ADC_AUTH",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GOOGLE_CLOUD_QUOTA_PROJECT",
        "GOOGLE_CLOUD_PROJECT",
        "GOOGLE_CLOUD_LOCATION",
        "GOOGLE_GENAI_USE_VERTEXAI",
        "GOOGLE_GENAI_USE_ENTERPRISE",
        "GOOGLE_GEMINI_BASE_URL",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
    ] {
        command.env_remove(name);
    }
}

/// Recognize a provider challenge independently of whether its URL can be shown.
pub(crate) fn classify_account_action(
    stdout: &[u8],
    stderr: &[u8],
    json: Option<&Value>,
) -> Option<CoreError> {
    let mut detected = false;
    let mut inspect = |text: &str| account_action_in_text(text, &mut detected);
    let url = match json {
        Some(value) => find_action_in_json(value, &mut inspect),
        None => inspect(&String::from_utf8_lossy(stdout)),
    }
    .or_else(|| inspect(&String::from_utf8_lossy(stderr)));
    detected.then(|| action_required(url.as_deref()))
}

fn find_action_in_json(
    value: &Value,
    inspect: &mut impl FnMut(&str) -> Option<String>,
) -> Option<String> {
    match value {
        Value::String(text) => inspect(text),
        Value::Array(items) => items
            .iter()
            .find_map(|item| find_action_in_json(item, inspect)),
        Value::Object(fields) => fields.iter().find_map(|(key, item)| {
            if *item == true && matches!(key.as_str(), "action_required" | "validation_required") {
                inspect(key);
            }
            find_action_in_json(item, inspect)
        }),
        _ => None,
    }
}

fn account_action_in_text(text: &str, detected: &mut bool) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    *detected |= [
        "action_required",
        "action required",
        "requires account action",
        "account verification required",
        "verify your account",
        "verify your identity",
        "validation_required",
        "validation required",
    ]
    .iter()
    .any(|marker| lower.contains(marker));

    let mut scanned = 0;
    for (start, _) in lower.match_indices("https://") {
        if start < scanned {
            continue;
        }
        let rest = &text[start..];
        let end = rest
            .find(|ch: char| {
                ch.is_whitespace() || ch.is_control() || matches!(ch, '"' | '\'' | '<' | '>' | '`')
            })
            .unwrap_or(rest.len());
        scanned = start + end;
        let candidate = rest[..end].trim_end_matches(['.', '!', '*', ';', ')', ']', '}', ',']);
        if let Some(url) = safe_agy_action_url(candidate) {
            *detected = true;
            return Some(url);
        }
        // A link to a provider origin can signal a challenge even when its
        // parameters prevent us from including it in the result.
        let authority = candidate["https://".len()..]
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default();
        let host = authority.strip_suffix(":443").unwrap_or(authority);
        *detected |= AGY_ACTION_ALLOWED_HOSTS
            .iter()
            .any(|allowed| host.eq_ignore_ascii_case(allowed));
    }
    None
}

/// The credential is intact but Google requires the user to act before it works again.
fn action_required(url: Option<&str>) -> CoreError {
    let mut message =
        "Google requires account action before AGY can use this credential.".to_owned();
    let mut details = serde_json::json!({ "reason": "action_required" });
    if let Some(url) = url {
        message.push_str(&format!(" Open {url}"));
        details["action_url"] = Value::String(url.into());
    }
    CoreError::PreflightBlocked {
        message,
        details: Some(details),
    }
}

pub(crate) fn account_action_details(error: &CoreError) -> Option<&Value> {
    match error {
        CoreError::PreflightBlocked {
            details: Some(details),
            ..
        } if details["reason"] == "action_required" => Some(details),
        _ => None,
    }
}

pub(crate) fn invalid_grant(output: &[u8]) -> bool {
    let output = String::from_utf8_lossy(output).to_ascii_lowercase();
    [
        "invalid_grant",
        "token has been expired or revoked",
        "refresh_token_reused",
    ]
    .iter()
    .any(|reason| output.contains(reason))
}

fn gemini_flag(dir: &Path) -> OsString {
    let mut flag = OsString::from("--gemini_dir=");
    flag.push(dir);
    flag
}

/// Build a command that cannot see the ambient AGY state.
pub(crate) fn isolated_command(binary: &Path, dir: &Path) -> std::process::Command {
    let mut command = crate::process::command_for(binary.as_os_str());
    command.arg(gemini_flag(dir));
    command.current_dir(dir);
    #[cfg(unix)]
    isolated_unix_env(&mut command, dir);
    #[cfg(windows)]
    {
        // Isolated profiles must never use the ambient Windows Credential Manager.
        command.env(super::windows::FILE_MODE_ENV, "1");
    }
    clear_alternative_auth(&mut command);
    command
}

#[cfg(unix)]
fn isolated_unix_env(command: &mut std::process::Command, dir: &Path) {
    command
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .env("XDG_RUNTIME_DIR", dir)
        .env("XDG_CACHE_HOME", dir.join("cache"))
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("XDG_DATA_HOME", dir.join("data"))
        .env("XDG_STATE_HOME", dir.join("state"))
        .env_remove("DBUS_SESSION_BUS_ADDRESS");
}

fn verify_refresh_candidate(
    vault: &AgyVault,
    source_hash: &str,
    original: &AgyOAuthTokenFile,
    written: &AgyOAuthTokenFile,
    expected: &AgyIdentity,
    credential_id: Option<&str>,
) -> Result<(), CoreError> {
    // A positive contradiction cannot be overwritten by fallback metadata.
    let observed_sub = token_sub(original);
    let expected_sub = if expected.sub.is_empty() {
        &observed_sub
    } else {
        &expected.sub
    };
    verify_quota_source(written, original, expected_sub)?;
    let hash = refresh_hash(written);
    if (!expected.email.is_empty()
        && !written.id_token_email.is_empty()
        && !same_name(&expected.email, &written.id_token_email))
        || hash != refresh_hash(original)
            && (vault
                .credentials
                .iter()
                .any(|s| Some(s.credential_id.as_str()) != credential_id && s.refresh_hash == hash)
                || vault.pending_refresh.iter().any(|(source, token)| {
                    source != source_hash && (source == &hash || refresh_hash(token) == hash)
                }))
    {
        return Err(CoreError::AgyIdentityMismatch);
    }
    Ok(())
}

fn exact_isolated_rotation_route(before: &AgyOAuthTokenFile, after: &AgyOAuthTokenFile) -> bool {
    if before.auth_method_str() != after.auth_method_str()
        || before.project_id != after.project_id
        || before.wif_provider != after.wif_provider
        || before.license_type.as_deref().map(str::to_ascii_lowercase)
            != after.license_type.as_deref().map(str::to_ascii_lowercase)
    {
        return false;
    }
    if before.auth_method_str() == Some("consumer") {
        return before.project_id.is_none()
            && before.effective_location().is_none()
            && after.effective_location().is_none();
    }
    before.is_business()
        && before
            .project_id
            .as_deref()
            .is_some_and(acct_protocol::valid_agy_project_id)
        && before
            .effective_location()
            .zip(after.effective_location())
            .is_some_and(|(a, b)| !a.trim().is_empty() && a.eq_ignore_ascii_case(b))
        && before
            .license_type
            .as_deref()
            .is_some_and(|license| !license.trim().is_empty())
}

impl AgyStore<'_> {
    /// Run the native refresh in a private directory while holding the operation lock.
    /// Any rotated refresh token is retained as pending before the userinfo
    /// request. The selected slot is not replaced until identity is verified.
    pub fn verify_in_isolated_dir(
        &self,
        vault: &mut AgyVault,
        mut candidate: AgyOAuthTokenFile,
        credential_id: Option<&str>,
        expected: &AgyIdentity,
        runner: &dyn AgyCliRunner,
        userinfo: &dyn UserInfoClient,
    ) -> Result<(AgyOAuthTokenFile, AgyIdentity), CoreError> {
        #[cfg(any(unix, test))]
        let layout_evidence = {
            #[cfg(unix)]
            let simulated = true;
            #[cfg(all(windows, test))]
            let simulated = runner.simulate_unix_layout();
            if simulated {
                Some(runner.unix_refresh_layout(self.paths)?)
            } else {
                None
            }
        };
        #[cfg(any(unix, test))]
        let native_layout = layout_evidence.map(|(layout, _)| layout);
        let fingerprint = refresh_hash(&candidate);
        let source_hash = if credential_id.is_some() {
            fingerprint.clone()
        } else {
            vault.pending_source(&fingerprint)
        };
        let original = candidate.clone();
        if let Some(id) = credential_id {
            let slot = vault.slot(id).ok_or_else(|| {
                CoreError::InvalidArgs("AGY credential slot does not exist".into())
            })?;
            if slot.refresh_hash != fingerprint {
                return Err(CoreError::InvalidArgs(
                    "AGY refresh token does not match the selected slot".into(),
                ));
            }
        }
        if let Some(pending) = vault.pending_refresh.get(&source_hash) {
            candidate = pending.clone();
        }
        verify_refresh_candidate(
            vault,
            &source_hash,
            &original,
            &candidate,
            expected,
            credential_id,
        )?;
        let dir = self.isolated_dir("verify-")?;
        for attempt in 0..2 {
            // AGY may rewrite the credential without its optional metadata, so merge
            // against the token this attempt actually started from: a retry must keep
            // metadata an earlier rotation reported.
            let attempt_metadata = candidate.clone();
            let original_hash = refresh_hash(&candidate);
            let mut grant = self.acquire_grant(&candidate)?;
            candidate.token.access_token.clear();
            candidate.token.expiry = EXPIRED.into();
            #[cfg(any(unix, test))]
            if let Some(layout) = native_layout {
                unix_layout::write_isolated(dir.path(), layout, &candidate)?;
            } else {
                write_isolated_token(dir.path(), &candidate)?;
            }
            #[cfg(all(windows, not(test)))]
            write_isolated_token(dir.path(), &candidate)?;
            let before = prelaunch_vault_digest(self)?;
            grant.begin()?;
            let run = catch_unwind(AssertUnwindSafe(|| runner.refresh(dir.path())));
            let run = match run {
                Ok(Err(error @ CoreError::ProviderNotStarted(_))) => {
                    return Err(cancel_unstarted_isolated(
                        self,
                        grant,
                        dir,
                        before,
                        &candidate,
                        #[cfg(any(unix, test))]
                        native_layout,
                        attempt != 0,
                        error,
                    ));
                }
                other => other,
            };
            let _presence = match lock_present_conversations(dir.path()) {
                Ok(presence) => presence,
                Err(error) => return Err(preserve_isolated_dir(dir, error)),
            };
            #[cfg(any(unix, test))]
            let mut alternate_written = false;
            #[cfg(all(windows, not(test)))]
            let alternate_written = false;
            let written = (|| {
                #[cfg(any(unix, test))]
                let mut written = if let Some(layout) = native_layout {
                    let sources = unix_layout::Sources::read(dir.path())?;
                    let changed = isolated_layout_changed(
                        &sources,
                        layout,
                        layout_evidence.is_some_and(|(_, allow)| allow),
                        matches!(&run, Ok(Ok(()))),
                    )?;
                    alternate_written = changed;
                    let result = sources.cli.as_deref().map(parse_cli_token).transpose()?;
                    let actual = result.as_ref().ok_or_else(|| {
                        CoreError::blocked(
                            "AGY removed the isolated credential; preserve the home for recovery",
                        )
                    })?;
                    if changed {
                        let prior_subject = prior_verified_layout_subject(
                            credential_id.and_then(|id| vault.slot(id)),
                            &attempt_metadata,
                            &expected.sub,
                        )?;
                        let observed_subject = actual.id_token.as_deref().and_then(extract_jwt_sub);
                        let old_jwt_subject = attempt_metadata
                            .id_token
                            .as_deref()
                            .and_then(extract_jwt_sub);
                        if old_jwt_subject
                            .as_deref()
                            .is_some_and(|subject| subject != prior_subject)
                            || observed_subject
                                .as_deref()
                                .is_some_and(|subject| subject != prior_subject)
                            || !exact_isolated_rotation_route(&attempt_metadata, actual)
                            || attempt_metadata.id_token_email.is_empty()
                            || !same_name(&attempt_metadata.id_token_email, &actual.id_token_email)
                        {
                            return Err(CoreError::AgyIdentityMismatch);
                        }
                    }
                    result
                } else {
                    read_isolated_token(dir.path())?
                };
                #[cfg(all(windows, not(test)))]
                let mut written = read_isolated_token(dir.path())?;
                if let Some(token) = written.as_mut() {
                    let checked = verify_refresh_candidate(
                        vault,
                        &source_hash,
                        &original,
                        token,
                        expected,
                        credential_id,
                    )
                    .and_then(|_| {
                        verify_refresh_candidate(
                            vault,
                            &source_hash,
                            &attempt_metadata,
                            token,
                            expected,
                            credential_id,
                        )
                    });
                    if refresh_hash(token) != original_hash {
                        // Retain even a conflicting grant as *unassigned* recovery
                        // evidence. Do not decorate a conflicting grant with the
                        // old slot's identity/route or publish it as that slot.
                        if checked.is_ok() {
                            merge_token_metadata(token, &attempt_metadata);
                        }
                        vault.stash_refresh(source_hash.clone(), None, token.clone())?;
                        if let Some(id) = credential_id {
                            let slot = vault.slot_mut(id)?;
                            slot.health = CredentialHealth::Unverified;
                            let sub = slot.account_sub.clone();
                            vault.update_status(&sub);
                        }
                        self.save(vault)?;
                    }
                    checked?;
                }
                Ok::<_, CoreError>(written)
            })();
            let written = match written {
                Ok(written) => written,
                Err(error) if alternate_written => {
                    return Err(uncertain_isolated_grant(dir, error))
                }
                Err(error) => return Err(preserve_isolated_dir(dir, error)),
            };
            let result = match run {
                Ok(result) => result,
                Err(panic) => resume_unwind(panic),
            };
            let result = result.map_err(|error| match &error {
                CoreError::CommandFailed(message) | CoreError::CredentialInvalid(message) => {
                    classify_account_action(message.as_bytes(), b"", None).unwrap_or(error)
                }
                _ => error,
            });
            let observed = written
                .as_ref()
                .map(|token| Fingerprint::from_refresh(&token.token.refresh_token))
                .transpose()?;
            match result {
                Ok(()) => {
                    let Some(mut token) =
                        written.filter(|token| !token.token.access_token.is_empty())
                    else {
                        return Err(uncertain_isolated_grant(
                            dir,
                            CoreError::CommandFailed(
                                "AGY did not write a refreshed access token".into(),
                            ),
                        ));
                    };
                    merge_token_metadata(&mut token, &attempt_metadata);
                    let identity = match userinfo.userinfo(&token.token.access_token) {
                        Err(error) if alternate_written => {
                            return Err(uncertain_isolated_grant(dir, error))
                        }
                        result => result?,
                    };
                    if (alternate_written
                        && verified_sub(&expected.sub) != Some(identity.sub.as_str()))
                        || identity.sub.trim().is_empty()
                        || identity.email.trim().is_empty()
                        || identity.sub.starts_with("unverified:")
                        || !expected.sub.is_empty()
                            && !expected.sub.starts_with("unverified:")
                            && expected.sub != identity.sub
                        || !expected.email.is_empty()
                            && !same_name(&expected.email, &identity.email)
                        || token
                            .id_token
                            .as_deref()
                            .and_then(extract_jwt_sub)
                            .is_some_and(|sub| sub != identity.sub)
                    {
                        return Err(if alternate_written {
                            uncertain_isolated_grant(dir, CoreError::AgyIdentityMismatch)
                        } else {
                            CoreError::AgyIdentityMismatch
                        });
                    }
                    token.id_token_email.clone_from(&identity.email);
                    grant.finish(observed, true)?;
                    return Ok((token, identity));
                }
                Err(CoreError::CredentialInvalid(_))
                    if attempt == 0
                        && written
                            .as_ref()
                            .is_some_and(|token| refresh_hash(token) != original_hash) =>
                {
                    if let Some(mut token) = written {
                        // Retry from the token this attempt wrote, metadata included.
                        merge_token_metadata(&mut token, &attempt_metadata);
                        candidate = token;
                    }
                    thread::sleep(Duration::from_millis(500));
                }
                Err(error) => {
                    if !matches!(error, CoreError::CredentialInvalid(_))
                        && account_action_details(&error).is_none()
                        && written
                            .as_ref()
                            .is_none_or(|token| refresh_hash(token) == original_hash)
                    {
                        return Err(uncertain_isolated_grant(dir, error));
                    }
                    return Err(error);
                }
            }
        }
        unreachable!("the second attempt always returns")
    }

    /// Verify and save one slot. Invalid-grant handling is scoped to its credential ID.
    pub fn verify_slot(
        &self,
        vault: &mut AgyVault,
        id: &str,
        runner: &dyn AgyCliRunner,
        userinfo: &dyn UserInfoClient,
    ) -> Result<AgyIdentity, CoreError> {
        let slot = vault
            .slot(id)
            .ok_or_else(|| CoreError::InvalidArgs("AGY credential slot does not exist".into()))?;
        if slot.health == CredentialHealth::Revoked {
            return Err(CoreError::CredentialInvalid(
                "The AGY credential slot is revoked".into(),
            ));
        }
        let account = vault
            .accounts
            .iter()
            .find(|account| account.sub == slot.account_sub)
            .ok_or_else(|| CoreError::InvalidConfig("AGY credential slot has no account".into()))?;
        let _idle = self.check_slot_idle(id)?;
        let expected = AgyIdentity {
            sub: account.sub.clone(),
            email: account.email.clone(),
        };
        let original_hash = slot.refresh_hash.clone();
        let mut resolved_sources = std::collections::HashSet::from([original_hash]);
        // A verified replacement resolves the preceding rotations of this
        // exact slot, including a second rotation after an assigned one.
        loop {
            let ancestors: Vec<_> = vault
                .pending_refresh
                .iter()
                .filter(|(source, token)| {
                    !resolved_sources.contains(*source)
                        && resolved_sources.contains(&refresh_hash(token))
                })
                .map(|(source, _)| source.clone())
                .collect();
            if ancestors.is_empty() {
                break;
            }
            resolved_sources.extend(ancestors);
        }
        let result = self.verify_in_isolated_dir(
            vault,
            slot.token_payload.clone(),
            Some(id),
            &expected,
            runner,
            userinfo,
        );
        let (token, identity) = match result {
            Err(error) if account_action_details(&error).is_some() => {
                vault.mark_validation_required(&expected.sub);
                self.save(vault)?;
                return Err(error);
            }
            Err(error @ CoreError::CredentialInvalid(_)) => {
                if vault
                    .slot(id)
                    .is_some_and(|slot| vault.requires_pending_verification(slot))
                {
                    // The old grant may already have been superseded. Retain
                    // the exact slot and the unconfirmed pending replacement.
                    return Err(CoreError::RecoveryRequired("The pending AGY credential could not be verified. Preserve the saved slot and pending authorization; verify again or resolve the credential locally".into()));
                }
                vault.revoke_slot(id)?;
                self.save(vault)?;
                return Err(error);
            }
            Err(error @ CoreError::AgyIdentityMismatch) => {
                vault.slot_mut(id)?.health = CredentialHealth::Unverified;
                vault.update_status(&expected.sub);
                self.save(vault)?;
                return Err(error);
            }
            other => other?,
        };
        vault.update_token(id, token)?;
        let slot = vault.slot_mut(id)?;
        slot.health = CredentialHealth::Valid;
        slot.last_verified_at = Utc::now().timestamp();
        vault.merge_verified(&expected.sub, &identity);
        vault
            .pending_refresh
            .retain(|source, _| !resolved_sources.contains(source));
        self.save(vault)?;
        Ok(identity)
    }
}

#[cfg(test)]
pub fn verify_with(
    paths: &Paths,
    alias: &str,
    runner: &dyn AgyCliRunner,
    userinfo: &dyn UserInfoClient,
) -> Result<AccountActionData, CoreError> {
    verify_with_active(paths, alias, runner, userinfo, |_| Ok(None))
}

fn verify_with_active(
    paths: &Paths,
    alias: &str,
    runner: &dyn AgyCliRunner,
    userinfo: &dyn UserInfoClient,
    active_reader: impl FnOnce(&Paths) -> Result<Option<Vec<u8>>, CoreError>,
) -> Result<AccountActionData, CoreError> {
    let store = AgyStore::new(paths);
    let _lock = store.lock_clear()?;
    let mut vault = store.load()?;
    let (sub, email, resolved) = {
        let account = vault.select_account(alias)?;
        (
            account.sub.clone(),
            account.email.clone(),
            account.alias.clone(),
        )
    };
    let slot = vault.resolve_slot(alias, &sub)?;
    let id = slot.credential_id.clone();
    if !slot.token_payload.region_is_consistent() {
        return Err(CoreError::AgyIdentityMismatch);
    }
    let live = active_reader(paths)?;
    if GrantGuard::new(&vault, live.as_deref())?.contains(&vault, &id) {
        return Err(shared_slot_error());
    }
    let identity = match store.verify_slot(&mut vault, &id, runner, userinfo) {
        Ok(identity) => identity,
        Err(error) => {
            let Some(details) = account_action_details(&error) else {
                return Err(error);
            };
            let mut data = action_data(AccountAction::Verify, resolved);
            data.verified = Some(false);
            data.action_required = Some(true);
            data.action_url = details["action_url"].as_str().and_then(safe_agy_action_url);
            data.action_email = (!email.is_empty()).then_some(email);
            return Ok(data);
        }
    };
    let account = vault
        .accounts
        .iter()
        .find(|account| account.sub == identity.sub)
        .ok_or_else(|| CoreError::InvalidConfig("Verified AGY account is missing".into()))?;
    let mut data = action_data(
        AccountAction::Verify,
        vault
            .slot(&id)
            .map_or(account.alias.as_str(), |slot| slot.alias(account)),
    );
    data.verified = Some(true);
    Ok(data)
}

pub fn verify(paths: &Paths, alias: &str) -> Result<AccountActionData, CoreError> {
    let binary = super::quota::resolve_binary(None)?;
    verify_with_active(
        paths,
        alias,
        &NativeAgyRunner { binary: &binary },
        &GoogleUserInfo,
        read_active_token,
    )
}

pub fn login(paths: &Paths, alias: &str, json: bool) -> Result<AccountActionData, CoreError> {
    login_bound(paths, alias, json, None, None)
}

fn login_selection_error<T>(reason: &'static str, message: &'static str) -> Result<T, CoreError> {
    Err(CoreError::PreflightBlocked {
        message: message.into(),
        details: Some(serde_json::json!({"reason": reason})),
    })
}

pub fn login_bound(
    paths: &Paths,
    alias: &str,
    json: bool,
    billing: Option<&AgyLoginBilling>,
    expected_identity: Option<&str>,
) -> Result<AccountActionData, CoreError> {
    login_advanced(
        paths,
        alias,
        json,
        AgyLoginBinding {
            billing,
            expected_identity,
            region_from: None,
            attempt: None,
        },
    )
}
#[derive(Debug, Clone, Copy)]
pub struct AgyLoginBinding<'a> {
    pub billing: Option<&'a AgyLoginBilling>,
    pub expected_identity: Option<&'a str>,
    pub region_from: Option<&'a str>,
    pub attempt: Option<&'a str>,
}
pub fn login_advanced(
    paths: &Paths,
    alias: &str,
    json: bool,
    binding: AgyLoginBinding<'_>,
) -> Result<AccountActionData, CoreError> {
    login_advanced_with_manual_code(paths, alias, json, binding, false)
}

pub fn login_advanced_with_manual_code(
    paths: &Paths,
    alias: &str,
    json: bool,
    binding: AgyLoginBinding<'_>,
    manual_code: bool,
) -> Result<AccountActionData, CoreError> {
    let AgyLoginBinding {
        billing,
        expected_identity,
        region_from,
        attempt,
    } = binding;
    validate_login_selection(json, billing, expected_identity)?;
    login_coordination::validate_extra(billing, expected_identity, region_from, attempt)?;
    validate_manual_code(json, billing, manual_code)?;
    let store = AgyStore::new(paths);
    let _lock = store.lock_clear()?;
    validate_alias(alias)?;
    let binary = super::quota::resolve_binary(None)?;
    let probe = || {
        read_explicit_ambient_token(paths)?
            .as_deref()
            .map(|raw| parse_cli_token(raw).map(|token| refresh_hash(&token)))
            .transpose()
    };
    login_with_checks(
        &store,
        alias,
        json,
        &NativeAgyRunner { binary: &binary },
        AgyLoginSelection {
            manual_code,
            billing,
            expected_identity,
            region_from,
            attempt,
            ambient_hash: &probe,
        },
        |vault, id| {
            let live = read_active_token(paths)?;
            let shared = GrantGuard::new(vault, live.as_deref())?;
            if shared.contains(vault, id) {
                let (processes, service) = super::health();
                if service.as_ref().is_none_or(|service| service.running)
                    || processes.iter().any(|process| process.running)
                {
                    return Err(CoreError::blocked(
                        "Close the shared AGY client before reauthorizing its current credential",
                    ));
                }
            }
            // Bind a live, exactly matched grant to its slot before replacing the
            // saved grant; the old shared record remains pending until switch.
            Ok(live
                .as_deref()
                .zip(shared.live_slot.as_deref())
                .filter(|(_, observed)| *observed == id)
                .and_then(|(raw, _)| {
                    let token = parse_cli_token(raw).ok()?;
                    let slot = vault.slot(id)?;
                    (refresh_hash(&token) == slot.refresh_hash)
                        .then(|| ActiveAgyRecord::new(slot, &token, raw))
                }))
        },
    )
}

// Explicit login cannot safely pick the first of disagreeing Linux/WSL
// native login files. Leave legacy status and discovery precedence unchanged.
fn read_explicit_ambient_token(paths: &Paths) -> Result<Option<Vec<u8>>, CoreError> {
    #[cfg(windows)]
    return read_active_token(paths);
    #[cfg(unix)]
    super::windows::select_active_sources(explicit_login_sources(&paths.gemini_dir())?)
}

fn explicit_login_sources(dir: &Path) -> Result<[Option<Vec<u8>>; 2], CoreError> {
    #[cfg(unix)]
    {
        let sources = unix_layout::Sources::read(dir)?;
        Ok([
            sources.cli.filter(|raw| !raw.is_empty()),
            sources.desktop.filter(|raw| !raw.is_empty()),
        ])
    }
    #[cfg(windows)]
    Ok([
        read_bytes(&dir.join(TOKEN_PATH), true)?.filter(|raw| !raw.is_empty()),
        read_bytes(&dir.join(JETSKI_TOKEN_PATH), true)?.filter(|raw| !raw.is_empty()),
    ])
}

fn read_bound_login_token(
    dir: &Path,
    billing: &AgyLoginBilling,
    source: Option<&AgyCredentialSlot>,
) -> Result<Option<AgyOAuthTokenFile>, CoreError> {
    #[cfg(windows)]
    require_unified_isolated_profile(dir)?;
    let mut selected: Option<AgyOAuthTokenFile> = None;
    let sources = match explicit_login_sources(dir) {
        Ok(sources) => sources,
        Err(CoreError::PreflightBlocked { ref message, .. })
            if message == super::windows::STORAGE_CONFLICT_MESSAGE =>
        {
            return login_selection_error("agy_login_billing_mismatch", "The isolated AGY login sources disagree about the authorization; the credential was not saved");
        }
        Err(error) => return Err(error),
    };
    for raw in sources.into_iter().flatten() {
        let token = parse_cli_token(&raw)?;
        if !token_matches_billing(&token, billing) {
            return login_selection_error("agy_login_billing_mismatch", "The isolated AGY authorization did not confirm the selected billing type, Google Cloud project or location; the credential was not saved");
        }
        login_coordination::validate_region_result(source, &token)?;
        if selected.as_ref().is_some_and(|prior| {
            refresh_hash(&token) != refresh_hash(prior)
                || token_sub(&token) != token_sub(prior)
                || !token
                    .id_token_email
                    .eq_ignore_ascii_case(&prior.id_token_email)
                || token.conflicts_with(prior)
                || token.region_conflicts_with(prior)
                || token
                    .license_type
                    .as_ref()
                    .zip(prior.license_type.as_ref())
                    .is_some_and(|(actual, expected)| actual != expected)
        }) {
            return login_selection_error("agy_login_billing_mismatch", "The isolated AGY login sources disagree about the authorization; the credential was not saved");
        }
        if selected.is_none() {
            selected = Some(token);
        }
    }
    Ok(selected)
}

fn read_login_token(dir: &Path) -> Result<Option<AgyOAuthTokenFile>, CoreError> {
    // Only this fresh sign-in directory belongs to the login attempt. Never
    // fall back to the ambient Credential Manager or an earlier active login.
    #[cfg(windows)]
    {
        require_unified_isolated_profile(dir)?;
        super::windows::select_active_sources([
            read_bytes(&dir.join(TOKEN_PATH), true)?.filter(|raw| !raw.is_empty()),
            read_bytes(&dir.join(JETSKI_TOKEN_PATH), true)?.filter(|raw| !raw.is_empty()),
        ])?
        .as_deref()
        .map(parse_cli_token)
        .transpose()
    }
    #[cfg(unix)]
    {
        unix_layout::Sources::read(dir)?
            .selected()?
            .as_deref()
            .map(parse_cli_token)
            .transpose()
    }
}

#[cfg(test)]
fn login_with(
    store: &AgyStore<'_>,
    alias: &str,
    json: bool,
    runner: &dyn AgyCliRunner,
) -> Result<AccountActionData, CoreError> {
    login_with_guard(store, alias, json, runner, |_, _| Ok(None))
}

fn validate_login_selection(
    json: bool,
    billing: Option<&AgyLoginBilling>,
    expected_identity: Option<&str>,
) -> Result<(), CoreError> {
    if expected_identity.is_some_and(|id| !acct_protocol::valid_agy_credential_identity(id))
        || expected_identity.is_some() && billing.is_none()
        || billing.is_some_and(|route| !route.is_valid())
    {
        return Err(CoreError::InvalidArgs(
            "AGY billing/credential selection is invalid".into(),
        ));
    }
    if json && matches!(billing, Some(AgyLoginBilling::Gcp { .. })) {
        return login_selection_error(
            "agy_login_terminal_required",
            "Google Cloud project login requires a visible interactive terminal",
        );
    }
    Ok(())
}

fn validate_manual_code(
    json: bool,
    billing: Option<&AgyLoginBilling>,
    manual_code: bool,
) -> Result<(), CoreError> {
    if manual_code && (json || matches!(billing, Some(AgyLoginBilling::Gcp { .. }))) {
        return Err(CoreError::InvalidArgs("--no-browser requires non-JSON ordinary Google subscription authorization; Google Cloud project selection uses the native interactive flow".into()));
    }
    Ok(())
}

fn token_matches_billing(token: &AgyOAuthTokenFile, billing: &AgyLoginBilling) -> bool {
    // Legacy credentials can use region instead of location. A positive
    // contradiction is not a trustworthy result for a new explicit choice.
    if !token.region_is_consistent() {
        return false;
    }
    billing.matches(
        token.auth_method_str(),
        token.project_id.as_deref(),
        token.effective_location(),
    )
}

#[cfg(test)]
fn login_with_guard(
    store: &AgyStore<'_>,
    alias: &str,
    json: bool,
    runner: &dyn AgyCliRunner,
    guard: impl Fn(&AgyVault, &str) -> Result<Option<ActiveAgyRecord>, CoreError>,
) -> Result<AccountActionData, CoreError> {
    login_with_guard_bound(store, alias, json, runner, None, None, guard)
}

#[cfg(test)]
fn login_with_guard_bound(
    store: &AgyStore<'_>,
    alias: &str,
    json: bool,
    runner: &dyn AgyCliRunner,
    billing: Option<&AgyLoginBilling>,
    expected_identity: Option<&str>,
    guard: impl Fn(&AgyVault, &str) -> Result<Option<ActiveAgyRecord>, CoreError>,
) -> Result<AccountActionData, CoreError> {
    login_with_checks(
        store,
        alias,
        json,
        runner,
        AgyLoginSelection {
            manual_code: false,
            billing,
            expected_identity,
            region_from: None,
            attempt: None,
            ambient_hash: &|| Ok(None),
        },
        guard,
    )
}

struct AgyLoginSelection<'a> {
    manual_code: bool,
    billing: Option<&'a AgyLoginBilling>,
    expected_identity: Option<&'a str>,
    region_from: Option<&'a str>,
    attempt: Option<&'a str>,
    ambient_hash: &'a dyn Fn() -> Result<Option<String>, CoreError>,
}

fn login_with_checks(
    store: &AgyStore<'_>,
    alias: &str,
    json: bool,
    runner: &dyn AgyCliRunner,
    selection: AgyLoginSelection<'_>,
    guard: impl Fn(&AgyVault, &str) -> Result<Option<ActiveAgyRecord>, CoreError>,
) -> Result<AccountActionData, CoreError> {
    let AgyLoginSelection {
        manual_code,
        billing,
        expected_identity,
        region_from,
        attempt,
        ambient_hash,
    } = selection;
    validate_login_selection(json, billing, expected_identity)?;
    login_coordination::validate_extra(billing, expected_identity, region_from, attempt)?;
    validate_manual_code(json, billing, manual_code)?;
    #[cfg(any(unix, test))]
    let native_layout = runner_unix_layout(runner, store.paths)?;
    let mut vault = store.load()?;
    login_coordination::prepare_attempt(&mut vault, attempt, Utc::now().timestamp())?;
    let expected = reauth_slot(&vault, alias)?.cloned();
    let source =
        login_coordination::region_source(&vault, region_from, billing, expected.is_some())?;
    let previous_ids: BTreeSet<String> = if billing.is_some() {
        vault
            .credentials
            .iter()
            .map(|slot| slot.credential_id.clone())
            .collect()
    } else {
        BTreeSet::new()
    };
    if let Some(billing) = billing {
        if expected.as_ref().map(|slot| slot.credential_id.as_str()) != expected_identity
            || expected
                .as_ref()
                .is_some_and(|slot| !token_matches_billing(&slot.token_payload, billing))
        {
            return login_selection_error("agy_login_selection_changed", "The selected AGY alias, saved credential, or billing route changed; refresh before authorizing");
        }
    }
    let _idle = if let Some(slot) = expected.as_ref() {
        if let Some(active) = guard(&vault, &slot.credential_id)? {
            vault.active = Some(active);
        }
        if vault.switch_pending_conflict(slot)
            || vault
                .pending_refresh
                .values()
                .any(|p| refresh_hash(p) == slot.refresh_hash)
        {
            return Err(CoreError::blocked(
                "Resolve the pending AGY credential rotation before reauthorizing this slot",
            ));
        }
        store.check_slot_idle(&slot.credential_id)?
    } else {
        None
    };
    // A private directory alone cannot prove the provider issued a distinct
    // grant. Observe the local shared source before and after the explicit
    // authorization; do not retain or export either credential's bytes.
    let before = if billing.is_some() {
        ambient_hash()?
    } else {
        None
    };
    let dir = store.isolated_dir("login-")?;
    runner.login_with_manual_code(dir.path(), json, billing, manual_code)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let token = loop {
        #[cfg(any(unix, test))]
        if let Some(layout) = native_layout {
            let sources = match unix_layout::Sources::read(dir.path()) {
                Err(CoreError::PreflightBlocked { ref message, .. })
                    if billing.is_some() && message == super::windows::STORAGE_CONFLICT_MESSAGE =>
                {
                    return login_selection_error("agy_login_billing_mismatch", "The isolated AGY login sources disagree about the authorization; the credential was not saved");
                }
                other => other?,
            };
            sources.require_layout(layout)?;
        }
        let observed = match billing {
            Some(route) => read_bound_login_token(dir.path(), route, source.as_ref())?,
            None => read_login_token(dir.path())?,
        };
        if let Some(token) = observed {
            break token;
        }
        if Instant::now() >= deadline {
            return Err(CoreError::LoginNoCredential);
        }
        thread::sleep(Duration::from_millis(80));
    };
    if billing.is_some_and(|route| !token_matches_billing(&token, route)) {
        return login_selection_error("agy_login_billing_mismatch", "The isolated AGY authorization did not confirm the selected billing type, Google Cloud project or location; the credential was not saved");
    }
    if billing.is_some()
        && (token_sub(&token).starts_with("unverified:") || token.id_token_email.is_empty())
    {
        return Err(CoreError::CredentialInvalid("The isolated AGY authorization did not return a verifiable Google account identity; the credential was not saved".into()));
    }
    if billing.is_some() {
        let after = ambient_hash()?;
        let candidate = refresh_hash(&token);
        if before.as_ref() == Some(&candidate)
            || after.as_ref() == Some(&candidate)
            || vault.pending_refresh.contains_key(&candidate)
            || vault
                .pending_refresh
                .values()
                .any(|pending| refresh_hash(pending) == candidate)
        {
            return login_selection_error("agy_login_grant_overlap", "The isolated AGY authorization reused a current shared or pending refresh authorization; it was not saved. Authorize an independent login");
        }
    }
    login_coordination::validate_region_result(source.as_ref(), &token)?;
    let alias = if let Some(expected) = expected {
        let sub = token_sub(&token);
        // Do not infer identity from the displayed email or an omitted route.
        // Only the same proven subject and explicit billing route can replace
        // the exact selected slot.
        if sub.starts_with("unverified:")
            || expected.account_sub != sub
            || token.auth_method.is_none()
            || expected.token_payload.auth_method.is_none()
            || !token.replacement_route_matches(&expected.token_payload)
            || !same_name(
                &token.id_token_email,
                &expected.token_payload.id_token_email,
            )
        {
            return Err(CoreError::CredentialInvalid(
                "The new AGY login does not match the selected verified identity and billing route"
                    .into(),
            ));
        }
        let hash = refresh_hash(&token);
        if vault
            .credentials
            .iter()
            .any(|slot| slot.credential_id != expected.credential_id && slot.refresh_hash == hash)
        {
            return Err(CoreError::blocked(
                "The new AGY grant already belongs to another saved credential slot",
            ));
        }
        if hash == expected.refresh_hash {
            return Err(CoreError::blocked("The new AGY login did not establish a distinct grant. Keep the existing slot and confirm the native login state"));
        }
        let id = expected.credential_id;
        match guard(&vault, &id) {
            Ok(Some(active)) => vault.active = Some(active),
            Ok(None) => (),
            Err(error) => return Err(preserve_isolated_dir(dir, error).login_save()),
        }
        let slot = vault.slot_mut(&id)?;
        slot.token_payload = token;
        slot.refresh_hash = hash;
        slot.health = CredentialHealth::Unverified;
        slot.last_verified_at = 0;
        slot.updated_at = Utc::now().timestamp();
        slot.source = CredentialSource::NativeAgyLogin;
        vault.update_status(&sub);
        alias.to_owned()
    } else {
        let sub = token_sub(&token);
        let hash = refresh_hash(&token);
        if vault.accounts.iter().any(|a| {
            (a.sub == sub
                && (a.disabled
                    || a.status == AccountStatus::Revoked
                    || !same_name(&a.email, &token.id_token_email)))
                || (a.sub != sub && same_name(&a.email, alias))
        }) || email_shadowed_by_other_owner(&vault, &sub, &token.id_token_email)
        {
            return Err(CoreError::blocked("The saved AGY identity or alias is disabled, revoked or ambiguous; resolve the existing account before adding a new authorization"));
        }
        if vault
            .credentials
            .iter()
            .any(|slot| slot.refresh_hash == hash)
        {
            return Err(CoreError::blocked(
                "The newly authorized AGY grant already belongs to a saved slot",
            ));
        }
        // Keep an existing route's alias stable when a new independent grant
        // is added for the same account and route.
        if source.is_some()
            || vault.credentials.iter().any(|slot| {
                slot.account_sub == sub && slot.token_payload.same_display_route(&token)
            })
        {
            vault.check_alias(alias, &sub)?;
            let id = vault.add_slot(&sub, token, CredentialSource::NativeAgyLogin);
            vault.slot_mut(&id)?.selector = Some(alias.to_owned());
            alias.to_owned()
        } else {
            register(
                &mut vault,
                token,
                Some(alias),
                CredentialSource::NativeAgyLogin,
            )?
        }
    };
    let confirmed_identity = if let Some(billing) = billing {
        let selected = reauth_slot(&vault, &alias)?
            .filter(|slot| token_matches_billing(&slot.token_payload, billing))
            .filter(|slot| match expected_identity {
                Some(id) => slot.credential_id == id,
                None => !previous_ids.contains(&slot.credential_id),
            });
        let Some(selected) = selected else {
            return login_selection_error("agy_login_selection_changed", "The saved result did not resolve to the intended AGY credential and billing route; the credential was not saved");
        };
        Some(selected.credential_id.clone())
    } else {
        None
    };
    if let Some(attempt) = attempt {
        let selected = confirmed_identity
            .as_ref()
            .and_then(|id| vault.slot(id))
            .ok_or_else(|| {
                CoreError::InvalidConfig("AGY login attempt has no confirmed credential".into())
            })?;
        let receipt = login_coordination::make_receipt(
            attempt,
            &alias,
            region_from,
            selected,
            Utc::now().timestamp(),
        )?;
        vault.login_receipts.insert(attempt.into(), receipt);
    }
    store
        .save(&vault)
        .map_err(|error| preserve_isolated_dir(dir, error).login_save())?;
    let mut receipt = action_data(AccountAction::Login, alias);
    receipt.login_identity = confirmed_identity;
    Ok(receipt)
}

fn reauth_slot<'a>(
    vault: &'a AgyVault,
    alias: &str,
) -> Result<Option<&'a AgyCredentialSlot>, CoreError> {
    // A direct slot identifier is precise; otherwise the visible route must
    // identify exactly one existing credential (including a revoked one).
    if let Some(slot) = vault.slot(alias) {
        if vault
            .accounts
            .iter()
            .any(|account| account.sub == slot.account_sub && account.disabled)
        {
            return Err(CoreError::blocked("The AGY account is disabled"));
        }
        return Ok(Some(slot));
    }
    let mut candidates = vault.credentials.iter().filter(|slot| {
        vault
            .accounts
            .iter()
            .find(|account| account.sub == slot.account_sub)
            .is_some_and(|account| same_name(slot.alias(account), alias))
    });
    let Some(slot) = candidates.next() else {
        return Ok(None);
    };
    if candidates.next().is_some() {
        return Err(CoreError::blocked("More than one saved credential uses this AGY alias. Reauthorize the exact intended slot"));
    }
    if vault
        .accounts
        .iter()
        .any(|account| account.sub == slot.account_sub && account.disabled)
    {
        return Err(CoreError::blocked("The AGY account is disabled"));
    }
    Ok(Some(slot))
}

// The aliases and credential IDs alone cannot prove independent refresh grants:
// imported or restored entries may refer to the same grant under different identities.
pub(super) struct GrantGuard {
    pub(super) live_slot: Option<String>,
    pub(super) live_hash: Option<String>,
}

impl GrantGuard {
    pub(super) fn new(vault: &AgyVault, live: Option<&[u8]>) -> Result<Self, CoreError> {
        Ok(Self {
            live_slot: live_slot_id(vault, live)?,
            live_hash: live
                .map(parse_cli_token)
                .transpose()?
                .as_ref()
                .map(refresh_hash),
        })
    }

    pub(super) fn contains(&self, vault: &AgyVault, id: &str) -> bool {
        if is_shared_slot(vault, id, self.live_slot.as_deref()) {
            return true;
        }
        let Some(slot) = vault.slot(id) else {
            return true;
        };
        let mut hashes = std::collections::HashSet::from([slot.refresh_hash.clone()]);
        // Follow known rotations both directions, including chains.
        loop {
            let size = hashes.len();
            for (previous, token) in &vault.pending_refresh {
                let next = refresh_hash(token);
                if hashes.contains(previous) || hashes.contains(&next) {
                    hashes.insert(previous.clone());
                    hashes.insert(next);
                }
            }
            if hashes.len() == size {
                break;
            }
        }
        self.live_hash.as_ref().is_some_and(|h| hashes.contains(h))
            || vault.active.as_ref().is_some_and(|active| {
                hashes.contains(&active.refresh_hash)
                    || hashes.contains(&active.backed_up_refresh_hash)
                    || vault
                        .slot(&active.credential_id)
                        .is_some_and(|other| hashes.contains(&other.refresh_hash))
            })
            || vault
                .credentials
                .iter()
                .any(|other| other.credential_id != id && hashes.contains(&other.refresh_hash))
    }
}

fn is_shared_slot(vault: &AgyVault, id: &str, observed: Option<&str>) -> bool {
    observed == Some(id)
        || vault
            .active
            .as_ref()
            .is_some_and(|active| active.credential_id == id)
}

pub(super) fn shared_slot_error() -> CoreError {
    CoreError::blocked("This AGY grant is reserved for the shared login. Use an independently authorized isolated credential instead")
}

pub(super) fn live_slot_id(
    vault: &AgyVault,
    raw: Option<&[u8]>,
) -> Result<Option<String>, CoreError> {
    let Some(raw) = raw else { return Ok(None) };
    let token = parse_cli_token(raw)?;
    Ok(vault
        .active_slot(raw, &token)
        .or_else(|| vault.matching_slot(None, &refresh_hash(&token)))
        .map(|slot| slot.credential_id.clone()))
}

/// A prepared isolated AGY home for one `acct run agy` invocation.
struct RunPlan {
    grant: Option<GrantUse>,
    slot: AgyCredentialSlot,
    dir: PathBuf,
    _home_lock: OperationLock,
    #[cfg(unix)]
    layout: UnixLayout,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RunPhase {
    Prepared,
    DispatchPending,
    AbortedBeforeNative,
    Completed,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantRunMarker {
    phase: RunPhase,
    original_slot: String,
    original_grant: String,
    persisted_slot: Option<String>,
    observed_token: Option<String>,
}
impl GrantRunMarker {
    fn new(plan: &RunPlan) -> Result<Self, CoreError> {
        let original = Fingerprint::from_saved_hash(&plan.slot.refresh_hash)?;
        Ok(Self {
            phase: RunPhase::Prepared,
            original_slot: String::from_utf8(plan.marker()?)
                .map_err(|_| CoreError::blocked("Invalid AGY run marker"))?,
            original_grant: original.private_hex(),
            persisted_slot: None,
            observed_token: None,
        })
    }
    fn save(&self, path: &Path) -> Result<(), CoreError> {
        atomic_write(
            path,
            &[b"grant-v2:".as_slice(), encode_json(self)?.as_slice()].concat(),
        )
    }
}

impl RunPlan {
    fn marker(&self) -> Result<Vec<u8>, CoreError> {
        let digest = sha256(&encode_json(&self.slot)?);
        #[cfg(unix)]
        return Ok(format!("{}:{digest}", self.layout.platform()).into_bytes());
        #[cfg(windows)]
        Ok(digest.into_bytes())
    }
}

pub fn retry_settings(paths: &Paths) -> Result<acct_protocol::AgyRetrySettings, CoreError> {
    let Some(bytes) = read_bytes(&paths.data_dir.join("agy-retry.json"), true)? else {
        return Ok(Default::default());
    };
    let settings: acct_protocol::AgyRetrySettings = decode_json(&bytes, "AGY retry settings")?;
    check_timeout(settings.timeout_secs)?;
    Ok(settings)
}

fn check_timeout(seconds: u64) -> Result<(), CoreError> {
    if !(1..=86400).contains(&seconds) {
        return Err(CoreError::InvalidArgs(
            "Choose an AGY retry timeout from 1 to 86400 seconds".into(),
        ));
    }
    Ok(())
}

pub fn set_retry_settings(
    paths: &Paths,
    settings: acct_protocol::AgyRetrySettings,
) -> Result<acct_protocol::AgyRetrySettings, CoreError> {
    check_timeout(settings.timeout_secs)?;
    let _lock = OperationLock::at(&paths.data_dir, "agy-retry.lock")?;
    atomic_write(
        &paths.data_dir.join("agy-retry.json"),
        &encode_json(&settings)?,
    )?;
    Ok(settings)
}

/// Run a child command against the selected account's isolated AGY home and bind its jobs.
pub fn run(
    paths: &Paths,
    target: RunTarget<'_>,
    no_job_bind: bool,
    args: &[OsString],
) -> Result<RunResult, CoreError> {
    let settings = retry_settings(paths)?;
    run_configured(
        paths,
        target,
        no_job_bind,
        args,
        settings.enabled.then_some(settings.timeout_secs),
        read_active_token,
    )
}

pub mod handoff;
mod watchdog;
#[cfg(unix)]
pub use watchdog::install_cli_cancellation;
const HANDOFF_PENDING: &str = ".acct-handoff-pending";
const RUN_PENDING: &str = ".acct-run-pending";

fn require_run_finished(dir: &Path) -> Result<(), CoreError> {
    let transfer = dir.join(HANDOFF_PENDING);
    reject_reparse_or_symlink(&transfer)?;
    if transfer.try_exists()? {
        return Err(CoreError::RecoveryRequired(format!(
            "AGY handoff interrupted. Inspect {} and the indicated staging directory before resuming",
            transfer.display()
        )));
    }
    let pending = dir.join(RUN_PENDING);
    reject_reparse_or_symlink(&pending)?;
    if pending.try_exists()? {
        return Err(CoreError::RecoveryRequired(format!(
            "AGY run was interrupted at {}. Stop remaining writers, then use acct jobs recover-agy --confirmed-stopped <slot>",
            pending.display()
        )));
    }
    Ok(())
}

pub(super) fn lock_present_conversations(home: &Path) -> Result<Vec<OperationLock>, CoreError> {
    let dir = home.join("antigravity-cli/presence");
    reject_reparse_or_symlink(&dir)?;
    let mut guards = Vec::new();
    if dir.try_exists()? {
        for entry in fs::read_dir(&dir)? {
            let name = entry?.file_name();
            let Some(name) = name.to_str().filter(|n| n.ends_with(".lock")) else {
                continue;
            };
            if let Some(lock) = OperationLock::shared_if_present(&dir, name)
                .map_err(|_| CoreError::blocked("An AGY conversation is still active"))?
            {
                guards.push(lock);
            }
        }
    }
    Ok(guards)
}

/// Explicit recovery is required after the wrapper was killed or a writer escaped.
/// A rotating token can only be reconciled against the exact slot seen at spawn.
pub fn recover_run(paths: &Paths, alias: &str) -> Result<Value, CoreError> {
    let store = AgyStore::new(paths);
    let lock = store.lock_clear()?;
    let vault = store.load()?;
    let (_, slot) = vault.resolve_switch_target(alias)?;
    let (_, root) = prepare_homes_root(paths)?;
    let home_lock = lock_run_home(&root, &slot.credential_id)?;
    let dir = resolve_run_home(&root, &managed_home_name(&slot.credential_id))?;
    let _presence = lock_present_conversations(&dir)?;
    let marker = dir.join(RUN_PENDING);
    let before =
        read_bytes(&marker, true)?.ok_or_else(|| CoreError::blocked("No pending AGY run"))?;
    let phased: Option<GrantRunMarker> = before
        .strip_prefix(b"grant-v2:")
        .map(|bytes| decode_json(bytes, "AGY managed run marker"))
        .transpose()?;
    let (managed_grant, before) = if let Some(record) = &phased {
        (true, record.original_slot.as_bytes())
    } else if let Some(legacy_marker) = before.strip_prefix(b"grant-v1:") {
        (true, legacy_marker)
    } else {
        (false, before.as_slice())
    };
    #[cfg(unix)]
    let (layout, recorded) = if let Some(digest) = before.strip_prefix(b"linux-unified:") {
        (UnixLayout::Unified, digest)
    } else if let Some(digest) = before.strip_prefix(b"linux:") {
        (UnixLayout::Legacy, digest)
    } else {
        (UnixLayout::Legacy, before)
    };
    #[cfg(windows)]
    let recorded = before;
    #[cfg(unix)]
    let isolated = unix_layout::read_isolated(&dir, Some(layout))?;
    #[cfg(windows)]
    let isolated = read_isolated_token(&dir)?;
    let written = isolated.ok_or_else(|| {
        CoreError::RecoveryRequired(
            "Missing AGY child token. Preserve the home for recovery".into(),
        )
    })?;
    let slot_digest = sha256(&encode_json(slot)?);
    let original_matches = recorded == slot_digest.as_bytes();
    let observed = Fingerprint::from_refresh(&written.token.refresh_token)?;
    let recovery_grant = if let Some(record) = &phased {
        let original = Fingerprint::from_saved_hash(&record.original_grant)?;
        match record.phase {
            RunPhase::Prepared | RunPhase::AbortedBeforeNative => {
                if !original_matches
                    || observed != original
                    || written != slot.token_payload
                    || record.persisted_slot.is_some()
                    || record.observed_token.is_some()
                {
                    return Err(CoreError::RecoveryRequired("The original prepared AGY profile changed; preserve it for manual recovery".into()));
                }
                let grant = GrantUse::recover_if_present(
                    &paths.data_dir,
                    store.grant_profile()?,
                    GrantProvider::Agy,
                    original,
                )?;
                grant.cancel_before_dispatch()?;
                remove_file(&marker)?;
                return Ok(serde_json::json!({"action":"recovered","alias":alias}));
            }
            RunPhase::Completed => {
                if record.persisted_slot.as_deref() != Some(slot_digest.as_str())
                    || record.observed_token.as_deref()
                        != Some(sha256(&encode_json(&written)?).as_str())
                {
                    return Err(CoreError::RecoveryRequired("The completed AGY writeback no longer matches its original profile; preserve the evidence".into()));
                }
                let grant = GrantUse::recover_if_present(
                    &paths.data_dir,
                    store.grant_profile()?,
                    GrantProvider::Agy,
                    original,
                )?;
                grant.finish(Some(observed), true)?;
                remove_file(&marker)?;
                return Ok(serde_json::json!({"action":"recovered","alias":alias}));
            }
            RunPhase::DispatchPending => {
                if record.persisted_slot.is_some() || record.observed_token.is_some() {
                    return Err(CoreError::RecoveryRequired("The pending AGY run record is inconsistent; preserve it for manual recovery".into()));
                }
                Some(GrantUse::recover(
                    &paths.data_dir,
                    store.grant_profile()?,
                    GrantProvider::Agy,
                    original,
                )?)
            }
        }
    } else if managed_grant && original_matches {
        Some(GrantUse::recover(
            &paths.data_dir,
            store.grant_profile()?,
            GrantProvider::Agy,
            Fingerprint::from_saved_hash(&slot.refresh_hash)?,
        )?)
    } else {
        None
    };
    let original_grant = phased
        .as_ref()
        .map(|r| Fingerprint::from_saved_hash(&r.original_grant))
        .transpose()?
        .or_else(|| {
            original_matches
                .then(|| Fingerprint::from_saved_hash(&slot.refresh_hash).ok())
                .flatten()
        });
    let pending_retained = vault.requires_pending_verification(slot)
        && vault.pending_refresh.get(&slot.refresh_hash) == Some(&written);
    if written != slot.token_payload && !pending_retained && !original_matches {
        return Err(CoreError::RecoveryRequired(
            "AGY slot changed. Preserve the isolated home for manual recovery".into(),
        ));
    }
    if pending_retained {
        remove_file(&marker)?;
        return Err(pending_run_verification());
    }
    let plan = RunPlan {
        grant: None,
        slot: slot.clone(),
        dir,
        _home_lock: home_lock,
        #[cfg(unix)]
        layout,
    };
    drop(lock);
    let (pending, observed, _, _) = finish_run_with_observation(&store, &plan)?;
    remove_file(&marker)?;
    drop(recovery_grant); // A stopped writer is not a positive provider receipt.
    if pending {
        return Err(pending_run_verification());
    }
    if managed_grant && original_grant.is_none_or(|original| observed == original) {
        return Err(CoreError::RecoveryRequired("Recovered the original AGY isolated home, but the previous authorization use is still unconfirmed. Sign in again directly to the intended AGY account; do not retry a copied old grant.".into()));
    }
    Ok(serde_json::json!({"action":"recovered", "alias":alias}))
}

pub fn run_with_timeout(
    paths: &Paths,
    target: RunTarget<'_>,
    no_job_bind: bool,
    args: &[OsString],
    seconds: u64,
) -> Result<RunResult, CoreError> {
    check_timeout(seconds)?;
    run_configured(
        paths,
        target,
        no_job_bind,
        args,
        Some(seconds),
        read_active_token,
    )
}

fn run_configured(
    paths: &Paths,
    target: RunTarget<'_>,
    no_job_bind: bool,
    args: &[OsString],
    seconds: Option<u64>,
    active_reader: impl FnOnce(&Paths) -> Result<Option<Vec<u8>>, CoreError>,
) -> Result<RunResult, CoreError> {
    let (program, rest) = args
        .split_first()
        .ok_or_else(|| CoreError::InvalidArgs("A child command is required".into()))?;
    if has_gemini_dir(rest) {
        return Err(CoreError::InvalidArgs(
            "acct run agy manages --gemini_dir. Remove it from the child arguments".into(),
        ));
    }
    let native = is_agy_program(program.as_os_str());
    #[cfg(all(unix, not(test)))]
    let (layout, binary) = {
        let binary = if native {
            let candidate = Path::new(program);
            if candidate.components().count() > 1 {
                super::quota::resolve_binary(Some(candidate))?
            } else {
                super::quota::resolve_binary(None)?
            }
        } else {
            super::quota::resolve_binary(None)?
        };
        let version = super::quota::detected_version(&binary, 3)?;
        (
            unix_layout::choose_layout(&paths.gemini_dir(), &version)?,
            binary,
        )
    };
    #[cfg(all(unix, test))]
    let layout = unix_layout::choose_layout(&paths.gemini_dir(), "1.5.27")?;
    let store = AgyStore::new(paths);
    let mut plan = prepare_run_with_active(
        paths,
        &store,
        target,
        active_reader,
        #[cfg(unix)]
        layout,
    )?;
    #[cfg(all(unix, not(test)))]
    let mut command = if native {
        crate::process::command_for(binary.as_os_str())
    } else {
        crate::process::command_for(program)
    };
    #[cfg(any(windows, test))]
    let mut command = crate::process::command_for(program);
    if native {
        // Use the exact managed OAuth home. Unified provider scope markers
        // must be private to this child, not written into the user's config.
        command.arg(gemini_flag(&plan.dir));
        #[cfg(unix)]
        if plan.layout == UnixLayout::Unified {
            isolated_unix_env(&mut command, &plan.dir);
        }
        #[cfg(windows)]
        command.env(super::windows::FILE_MODE_ENV, "1");
        clear_alternative_auth(&mut command);
    }
    command.args(rest);
    command.stdin(Stdio::inherit());
    let marker = plan.dir.join(RUN_PENDING);
    let mut grant = plan
        .grant
        .take()
        .ok_or_else(|| CoreError::blocked("Missing AGY managed grant lease"))?;
    let mut record = GrantRunMarker::new(&plan)?;
    record.save(&marker)?;
    grant.begin()?;
    record.phase = RunPhase::DispatchPending;
    record.save(&marker)?;
    let child = match watchdog::run(
        &mut command,
        no_job_bind,
        seconds.map(Duration::from_secs),
        native.then_some(&plan.dir),
    ) {
        Err(watchdog::RunFailure::BeforeSpawn(error)) => {
            let cleanup = (|| {
                // The durable abort must precede clearing the exact old grant.
                // A crash can then be recovered without treating DispatchPending
                // as proof of no native call.
                record.phase = RunPhase::AbortedBeforeNative;
                record.save(&marker)?;
                let _presence = lock_present_conversations(&plan.dir)?;
                let _lock = lock_run_writeback(&store)?;
                #[cfg(unix)]
                let actual = unix_layout::read_isolated(&plan.dir, Some(plan.layout))?;
                #[cfg(windows)]
                let actual = read_isolated_token(&plan.dir)?;
                if actual.as_ref() != Some(&plan.slot.token_payload)
                    || store.load()?.slot(&plan.slot.credential_id) != Some(&plan.slot)
                {
                    return Err(CoreError::RecoveryRequired("The original AGY profile changed before launch; preserve it for local review".into()));
                }
                grant.cancel_before_dispatch()?;
                remove_file(&marker)
            })();
            return match cleanup {
                Ok(()) => Err(error),
                Err(problem) => Err(CoreError::RecoveryRequired(format!(
                    "AGY did not launch. {error}. Could not finish clearing the original no-dispatch record: {problem}. Inspect the original isolated home."
                ))),
            };
        }
        Err(watchdog::RunFailure::MayHaveStarted(error)) => Err(error),
        Ok(result) => Ok(result),
    };
    if let Err(error @ CoreError::RecoveryRequired(_)) = child {
        return Err(error);
    }
    // A daemon may have detached and closed its inherited pipes. If AGY still
    // owns a presence lock, leave the marker and the rotating child token intact.
    let _presence = lock_present_conversations(&plan.dir).map_err(|_| CoreError::RecoveryRequired(
        "Cannot confirm AGY stopped writing. Stop all writers, then use acct jobs recover-agy --confirmed-stopped <slot>".into()
    ))?;
    let stopped = child.is_ok();
    // A timeout, cancellation or non-successful child exit is not proof the
    // original grant's use completed. Positive stop plus a durable rotated
    // token still permits the new grant independently; the old stays fenced.
    let verified_completion = child
        .as_ref()
        .is_ok_and(|outcome| outcome.exit_code == 0 && outcome.natural_completion);
    let original = Fingerprint::from_saved_hash(&plan.slot.refresh_hash)?;
    let token_persistence_error = finish_run_with_observation(&store, &plan)
        .and_then(|(pending, observed, token_digest, slot_digest)| {
            if verified_completion && !pending {
                record.phase = RunPhase::Completed;
                record.persisted_slot = Some(slot_digest);
                record.observed_token = Some(token_digest);
                record.save(&marker)?;
            }
            grant.finish(Some(observed), verified_completion && !pending)?;
            // The durable Completed phase makes a crash after clearing the
            // grant but before deleting this marker safely recoverable.
            if stopped && (verified_completion || observed != original) {
                remove_file(&marker)?;
            }
            if pending {
                return Err(pending_run_verification());
            }
            if !verified_completion && observed == original {
                return Err(CoreError::RecoveryRequired(
                    "The AGY run did not establish completed use of its original grant. Confirm all writers stopped, then recover the original isolated slot with acct jobs recover-agy --confirmed-stopped <slot>, or sign in again directly to the intended account.".into(),
                ));
            }
            Ok(())
        })
        .err();
    let watchdog::RunOutcome { exit_code, ids, .. } = child.map_err(|error| match &token_persistence_error {
        Some(persistence) => CoreError::CommandFailed(format!(
            "AGY child execution or capture failed. {error}. Could not persist AGY credentials. {persistence}"
        )),
        None => error,
    })?;
    Ok(RunResult {
        exit_code,
        binding_error: if token_persistence_error.is_some() && !ids.is_empty() {
            Some(CoreError::RecoveryRequired("AGY job identity has not been confirmed. Verify the saved credential before binding new conversations".into()))
        } else {
            bind_run_jobs(&store, &plan, ids).err()
        },
        token_persistence_error,
    })
}

/// Release the vault lock before spawning, but keep the home locked through writeback.
#[cfg(test)]
fn prepare_run(
    paths: &Paths,
    store: &AgyStore<'_>,
    target: RunTarget<'_>,
) -> Result<RunPlan, CoreError> {
    prepare_run_with_active(
        paths,
        store,
        target,
        |_| Ok(None),
        #[cfg(unix)]
        UnixLayout::Legacy,
    )
}

fn prepare_run_with_active(
    paths: &Paths,
    store: &AgyStore<'_>,
    target: RunTarget<'_>,
    active_reader: impl FnOnce(&Paths) -> Result<Option<Vec<u8>>, CoreError>,
    #[cfg(unix)] layout: UnixLayout,
) -> Result<RunPlan, CoreError> {
    let _lock = store.lock_clear()?;
    #[cfg(unix)]
    unix_layout::Sources::read(&paths.gemini_dir())?.require_layout(layout)?;
    let vault = store.load()?;
    let (configured_root, root) = prepare_homes_root(paths)?;
    let _jobs_lock = headless::lock_jobs(&paths.data_dir)?;
    let mut jobs = headless::load_jobs(&paths.data_dir)?;
    let (account, slot, legacy) = match target {
        RunTarget::Alias(name) => {
            let (account, slot) = vault.resolve_switch_target(name)?;
            let legacy_name = legacy_home_name(slot.alias(account), &account.sub);
            // An unreadable or mismatched alias home stays in place. New runs can
            // still use the credential's own home.
            let legacy = (!is_managed_home_name(&legacy_name))
                .then(|| resolve_run_home(&root, &legacy_name).ok())
                .flatten();
            #[cfg(windows)]
            if let Some(dir) = legacy.as_ref() {
                // A known previous Windows layout is not just an unrelated
                // alias home. Block before making a second managed profile.
                require_unified_isolated_profile(dir)?;
            }
            #[cfg(unix)]
            if let Some(dir) = legacy.as_ref() {
                let sources = unix_layout::Sources::read(dir)?;
                sources.require_layout(layout)?;
                if sources.desktop.is_some() {
                    return Err(CoreError::blocked("A legacy AGY home has a desktop credential source; preserve it for local review"));
                }
            }
            let legacy = legacy
                .filter(|dir| legacy_slot(&vault, dir).is_ok_and(|matched| matched == Some(slot)));
            (account, slot, legacy)
        }
        RunTarget::ForJob(id) => {
            let binding = jobs.get(id).ok_or_else(|| {
                CoreError::InvalidArgs("No AGY account is bound to this job".into())
            })?;
            let bound = resolve_for_job_binding(&vault, binding, &configured_root, &root)?;
            (bound.account, bound.slot, bound.legacy)
        }
    };
    if !slot.token_payload.region_is_consistent() {
        return Err(CoreError::AgyIdentityMismatch);
    }
    if vault.requires_pending_verification(slot) {
        return Err(CoreError::blocked("This AGY slot has a pending unverified refresh. Verify the saved account before running an isolated child"));
    }
    let live = active_reader(paths)?;
    if GrantGuard::new(&vault, live.as_deref())?.contains(&vault, &slot.credential_id) {
        return Err(shared_slot_error());
    }
    let home_lock = lock_run_home(&root, &slot.credential_id)?;
    let grant = store.acquire_grant(&slot.token_payload)?;
    let name = managed_home_name(&slot.credential_id);
    let dir = resolve_run_home(&root, &name)?;
    if let Some(legacy) = legacy {
        #[cfg(unix)]
        unix_layout::Sources::read(&legacy)?.require_layout(layout)?;
        let mut changed = false;
        for binding in jobs.values_mut().filter(|binding| {
            binding.provider == AccountProvider::Agy
                && binding.credential_id.is_none()
                && binding.sub.as_deref().map_or_else(
                    || same_name(&binding.alias, slot.alias(account)),
                    |sub| sub == account.sub,
                )
                && bound_home_leaf(&binding.home_dir, &configured_root, &root).is_ok_and(|leaf| {
                    legacy
                        .file_name()
                        .and_then(OsStr::to_str)
                        .is_some_and(|name| headless::same_alias(name, &leaf))
                })
        }) {
            binding.alias = slot.alias(account).to_owned();
            binding.credential_id = Some(slot.credential_id.clone());
            binding.sub = verified_sub(&account.sub).map(str::to_owned);
            binding.home_dir = home_string(&dir);
            changed = true;
        }
        match fs::remove_dir(&dir) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) if error.kind() == io::ErrorKind::DirectoryNotEmpty => {
                return Err(CoreError::blocked(format!(
                    "Cannot migrate the legacy AGY home at {} because the credential home at {} already contains data",
                    legacy.display(),
                    dir.display()
                )));
            }
            result => result?,
        }
        fs::rename(&legacy, &dir)?;
        if changed {
            if let Err(error) = headless::store_jobs(&paths.data_dir, &jobs) {
                fs::rename(&dir, &legacy)?;
                return Err(error);
            }
        }
    }
    create_private_dir(&dir)?;
    let dir = resolve_run_home(&root, &name)?;
    require_run_finished(&dir)?;
    #[cfg(unix)]
    {
        let sources = unix_layout::Sources::read(&dir)?;
        sources.require_layout(layout)?;
        if sources.desktop.is_some() {
            return Err(CoreError::blocked("An isolated AGY CLI home also contains a desktop credential; preserve it for local review"));
        }
        if unix_layout::read_isolated(&dir, Some(layout))?.as_ref() != Some(&slot.token_payload) {
            unix_layout::write_isolated(&dir, layout, &slot.token_payload)?;
        }
    }
    #[cfg(windows)]
    if read_isolated_token(&dir)?.as_ref() != Some(&slot.token_payload) {
        write_isolated_token(&dir, &slot.token_payload)?;
    }
    Ok(RunPlan {
        grant: Some(grant),
        slot: slot.clone(),
        dir,
        _home_lock: home_lock,
        #[cfg(unix)]
        layout,
    })
}

fn job_identity_mismatch() -> CoreError {
    CoreError::blocked("The AGY job binding does not match a verified credential and home")
}

/// Create and resolve the isolated AGY homes root shared by runs and job queries.
pub(crate) fn prepare_homes_root(paths: &Paths) -> Result<(PathBuf, PathBuf), CoreError> {
    let configured_root = paths.agy_homes_dir();
    create_private_dir(&configured_root)?;
    let root = configured_root.canonicalize()?;
    Ok((configured_root, root))
}

/// The account and credential a job binding may use.
pub(crate) struct BoundJob<'a> {
    pub account: &'a AgyAccount,
    pub slot: &'a AgyCredentialSlot,
    /// The legacy home a run must migrate when the binding predates managed homes.
    pub legacy: Option<PathBuf>,
}

/// Resolve a job binding with the same rules for runs and quota queries.
pub(crate) fn resolve_for_job_binding<'a>(
    vault: &'a AgyVault,
    binding: &JobBinding,
    configured_root: &Path,
    root: &Path,
) -> Result<BoundJob<'a>, CoreError> {
    if binding.provider != AccountProvider::Agy {
        return Err(CoreError::InvalidArgs(
            "This job is bound to Codex, not AGY".into(),
        ));
    }
    let leaf = bound_home_leaf(&binding.home_dir, configured_root, root)?;
    let dir = resolve_run_home(root, &leaf)?;
    if let Some(id) = &binding.credential_id {
        let (account, slot) = vault.resolve_switch_target(id)?;
        if slot.credential_id != *id
            || leaf != managed_home_name(id)
            || binding.sub.as_ref().is_some_and(|sub| *sub != account.sub)
        {
            return Err(job_identity_mismatch());
        }
        return Ok(BoundJob {
            account,
            slot,
            legacy: None,
        });
    }
    let account = if let Some(sub) = &binding.sub {
        vault
            .accounts
            .iter()
            .find(|account| &account.sub == sub)
            .ok_or_else(job_identity_mismatch)?
    } else {
        vault.resolve_account(&binding.alias)?
    };
    if account.disabled {
        return Err(CoreError::blocked("The AGY account is disabled"));
    }
    if is_managed_home_name(&leaf) {
        return Err(job_identity_mismatch());
    }
    let slot = legacy_slot(vault, &dir)?
        .filter(|slot| slot.account_sub == account.sub && slot.health != CredentialHealth::Revoked)
        .ok_or_else(job_identity_mismatch)?;
    Ok(BoundJob {
        account,
        slot,
        legacy: Some(dir),
    })
}

fn verified_sub(sub: &str) -> Option<&str> {
    (!sub.starts_with("unverified:")).then_some(sub)
}

fn bound_home_leaf(stored: &str, configured_root: &Path, root: &Path) -> Result<String, CoreError> {
    let stored = home_string(Path::new(stored));
    let (parent, leaf) = stored
        .rsplit_once(std::path::is_separator)
        .ok_or_else(outside_run_home)?;
    let parent = Path::new(parent);
    if ![configured_root, root].into_iter().any(|root| {
        let spelling = home_string(root);
        let root = Path::new(&spelling);
        within(parent, root) && within(root, parent)
    }) || !valid_home_leaf(leaf)
    {
        return Err(outside_run_home());
    }
    Ok(leaf.into())
}

fn outside_run_home() -> CoreError {
    CoreError::blocked(
        "The AGY home is outside the isolated AGY homes directory or has an invalid name",
    )
}

fn resolve_run_home(root: &Path, leaf: &str) -> Result<PathBuf, CoreError> {
    if !valid_home_leaf(leaf) {
        return Err(outside_run_home());
    }
    let dir = root.join(leaf);
    reject_reparse_or_symlink(&dir)?;
    match dir.canonicalize() {
        Ok(resolved)
            if resolved.parent() == Some(root)
                && resolved
                    .file_name()
                    .and_then(OsStr::to_str)
                    .is_some_and(|name| headless::same_alias(name, leaf))
                && resolved.is_dir() =>
        {
            Ok(resolved)
        }
        Ok(_) => Err(outside_run_home()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(dir),
        Err(error) => Err(error.into()),
    }
}

fn valid_home_leaf(leaf: &str) -> bool {
    let mut parts = Path::new(leaf).components();
    matches!(parts.next(), Some(Component::Normal(name)) if name == OsStr::new(leaf))
        && parts.next().is_none()
        && leaf.len() <= 255
        && !leaf.ends_with(['.', ' '])
        && !leaf.chars().any(|ch| {
            ch.is_control() || matches!(ch, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
        })
        && !is_reserved_name(leaf)
}

pub(crate) fn managed_home_name(id: &str) -> String {
    format!("slot-{}", sha256(id.as_bytes()))
}

fn is_managed_home_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.strip_prefix("slot-").is_some_and(|digest| {
        digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

fn legacy_slot<'a>(
    vault: &'a AgyVault,
    dir: &Path,
) -> Result<Option<&'a AgyCredentialSlot>, CoreError> {
    Ok(
        read_isolated_token(dir)?
            .and_then(|token| vault.matching_slot(None, &refresh_hash(&token))),
    )
}

fn run_lock_name(id: &str) -> String {
    format!(".{}.lock", managed_home_name(id))
}

fn lock_run_home(root: &Path, id: &str) -> Result<OperationLock, CoreError> {
    OperationLock::at(root, &run_lock_name(id)).map_err(|error| match error {
        CoreError::PreflightBlocked {
            details: None,
            ref message,
        } if message == "Another account operation is already running" => {
            CoreError::blocked("This AGY credential's isolated home is already in use")
        }
        other => other,
    })
}

fn lock_run_writeback(store: &AgyStore<'_>) -> Result<OperationLock, CoreError> {
    let start = Instant::now();
    let lock = loop {
        match store.lock() {
            Err(CoreError::PreflightBlocked { .. }) if start.elapsed() < Duration::from_secs(2) => {
                thread::sleep(Duration::from_millis(20));
            }
            result => break result?,
        }
    };
    require_tx_clear(&store.paths.data_dir)?;
    Ok(lock)
}

/// Persist any token the child rotated into its isolated home.
fn pending_run_verification() -> CoreError {
    CoreError::RecoveryRequired("The child rotated its AGY authorization, but its identity or billing route was not confirmed. The pending credential is preserved separately; verify the saved account before running again".into())
}

#[cfg(test)]
fn finish_run(store: &AgyStore<'_>, plan: &RunPlan) -> Result<bool, CoreError> {
    finish_run_with_observation(store, plan).map(|(pending, _, _, _)| pending)
}

fn finish_run_with_observation(
    store: &AgyStore<'_>,
    plan: &RunPlan,
) -> Result<(bool, Fingerprint, String, String), CoreError> {
    #[cfg(unix)]
    let written = unix_layout::read_isolated(&plan.dir, Some(plan.layout))?;
    #[cfg(windows)]
    let written = read_isolated_token(&plan.dir)?;
    let Some(written) = written else {
        return Err(CoreError::RecoveryRequired(
            "The AGY child credential was removed; preserve the home for local recovery".into(),
        ));
    };
    let observed = Fingerprint::from_refresh(&written.token.refresh_token)?;
    let token_digest = sha256(&encode_json(&written)?);
    let result = (|| {
        let _lock = lock_run_writeback(store)?;
        let mut vault = store.load()?;
        let id = &plan.slot.credential_id;
        if vault.slot(id) != Some(&plan.slot) {
            return Err(CoreError::blocked(
                "The AGY vault slot changed while the child was running",
            ));
        }
        let pending = if written == plan.slot.token_payload && written.region_is_consistent() {
            false
        } else {
            let pending =
                vault.record_isolated_token(id, &plan.slot.token_payload, written.clone())?;
            store.save(&vault)?;
            pending
        };
        let slot_digest = sha256(&encode_json(
            vault.slot(id).ok_or_else(job_identity_mismatch)?,
        )?);
        let actual = store.load()?;
        if actual.slot(id) != vault.slot(id) {
            return Err(CoreError::RecoveryRequired(
                "AGY vault writeback could not be read back exactly".into(),
            ));
        }
        Ok((pending, observed, token_digest, slot_digest))
    })();
    result.map_err(|error| preserve_run_rotation(store, plan, written, error))
}

fn preserve_run_rotation(
    store: &AgyStore<'_>,
    plan: &RunPlan,
    token: AgyOAuthTokenFile,
    error: CoreError,
) -> CoreError {
    let saved = (|| {
        let dir = store.isolated_dir("run-conflict-")?;
        let path = dir.path().join("credential.snapshot");
        let mut snapshot = plan.slot.clone();
        snapshot.refresh_hash = refresh_hash(&token);
        snapshot.token_payload = token;
        atomic_write(&path, &store.crypto.encrypt(&encode_json(&snapshot)?)?)?;
        let _ = dir.keep();
        Ok::<_, CoreError>(path)
    })();
    match saved {
        Ok(path) => CoreError::RecoveryRequired(format!(
            "{error}. The child's credential was preserved at {}", path.display()
        )),
        Err(snapshot_error) => CoreError::RecoveryRequired(format!(
            "{error}. Could not save a recovery snapshot: {snapshot_error}. The child's token is in {}",
            {
                #[cfg(unix)]
                let path=plan.layout.cli();
                #[cfg(windows)]
                let path=TOKEN_PATH;
                plan.dir.join(path).display().to_string()
            }
        )),
    }
}

fn bind_run_jobs(
    store: &AgyStore<'_>,
    plan: &RunPlan,
    ids: BTreeSet<String>,
) -> Result<(), CoreError> {
    if ids.is_empty() {
        return Ok(());
    }
    let _lock = lock_run_writeback(store)?;
    let vault = store.load()?;
    let id = &plan.slot.credential_id;
    let slot = vault.slot(id).ok_or_else(job_identity_mismatch)?;
    let account = vault.resolve_account(id)?;
    headless::bind_job_entries(
        &store.paths.data_dir,
        AccountProvider::Agy,
        slot.alias(account),
        &plan.dir,
        Some((verified_sub(&slot.account_sub), id)),
        ids,
    )
}

fn is_agy_program(program: &OsStr) -> bool {
    let name = Path::new(program)
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    name == "agy" || name == "agy.exe"
}

fn has_gemini_dir(args: &[OsString]) -> bool {
    args.iter().any(|arg| {
        let arg = arg.to_string_lossy();
        let option = arg
            .split_once('=')
            .map_or(arg.as_ref(), |(option, _)| option);
        matches!(option, "--gemini_dir" | "-gemini_dir")
    })
}

/// A portable directory name for one account's isolated AGY home.
fn legacy_home_name(alias: &str, sub: &str) -> String {
    let source = if alias.trim().is_empty() { sub } else { alias };
    let mut name: String = source
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    name = name.trim_matches('.').to_owned();
    if name.is_empty() {
        name = "account".into();
    }
    if is_reserved_name(&name) {
        name.insert(0, '_');
    }
    name
}

fn is_reserved_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_lowercase();
    matches!(
        stem.as_str(),
        "con" | "prn" | "aux" | "nul" | "conin$" | "conout$"
    ) || ["com", "lpt"].iter().any(|prefix| {
        stem.strip_prefix(prefix).is_some_and(|suffix| {
            matches!(suffix.as_bytes(), [b'1'..=b'9']) || matches!(suffix, "¹" | "²" | "³")
        })
    })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod run_security_tests {
    use super::*;

    #[test]
    fn run_home_rejects_nonportable_and_non_child_paths() {
        let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let root = temp.path();
        for leaf in [
            "..",
            ".",
            "outside/name",
            "outside\\name",
            "anything:stream",
            "NUL",
            "prn.txt",
            "aUx .txt",
            "CoM9",
            "lpt¹",
            "C:drive",
            "name.",
            "name ",
            "null\0byte",
            "child/.",
        ] {
            assert!(!valid_home_leaf(leaf), "{leaf:?}");
            let stored = format!("{}{}{leaf}", home_string(root), std::path::MAIN_SEPARATOR);
            assert!(bound_home_leaf(&stored, root, root).is_err(), "{leaf:?}");
        }
        let valid = root.join("valid");
        assert_eq!(
            bound_home_leaf(&home_string(&valid), root, root).unwrap(),
            "valid"
        );
        for suffix in [".", ""] {
            let stored = format!(
                "{}{separator}{suffix}",
                home_string(&valid),
                separator = std::path::MAIN_SEPARATOR
            );
            assert!(bound_home_leaf(&stored, root, root).is_err(), "{stored:?}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.parent().unwrap(), &valid).unwrap();
            assert!(resolve_run_home(root, "valid").is_err());
        }
    }

    #[test]
    fn run_locks_the_home_and_preserves_rotation_when_the_vault_has_changed() {
        let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let paths = Paths::from_dirs(temp.path().into(), temp.path().join("data"), None, None);
        let store = AgyStore::new(&paths);
        let token = parse_cli_token(
            br#"{"id_token_email":"one@example.test","token":{"refresh_token":"original"}}"#,
        )
        .unwrap();
        let mut vault = AgyVault::default();
        register(
            &mut vault,
            token.clone(),
            Some("one"),
            CredentialSource::NativeAgyLogin,
        )
        .unwrap();
        store.save(&vault).unwrap();
        let plan = prepare_run(&paths, &store, RunTarget::Alias("one")).unwrap();
        let second = prepare_run(&paths, &store, RunTarget::Alias("one"));
        assert!(second.is_err_and(|error| error.to_string().contains("already in use")));
        assert!(remove(&paths, "one").is_err());

        let mut competing = token.clone();
        competing.token.access_token = "newer-access-only".into();
        vault
            .update_token(&plan.slot.credential_id, competing.clone())
            .unwrap();
        store.save(&vault).unwrap();
        let mut rotated = token;
        rotated.token.refresh_token = "child-rotated".into();
        write_isolated_token(&plan.dir, &rotated).unwrap();
        let error = finish_run(&store, &plan).unwrap_err();
        assert!(error.to_string().contains("credential was preserved"));
        assert!(store.load().unwrap().credentials[0].token_payload == competing);
        let recoveries = fs::read_dir(paths.data_dir.join("verify"))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(recoveries.len(), 1);
        let snapshot = fs::read(recoveries[0].path().join("credential.snapshot")).unwrap();
        let saved: AgyCredentialSlot = decode_json(
            &store.crypto.decrypt(&snapshot).unwrap(),
            "rotation snapshot",
        )
        .unwrap();
        assert_eq!(saved.credential_id, plan.slot.credential_id);
        assert!(saved.token_payload == rotated);
    }
}
