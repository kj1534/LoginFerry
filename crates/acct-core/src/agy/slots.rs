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
    JobBinding, AGY_ACTION_ALLOWED_HOSTS,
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
    journal::home_string,
    paths::Paths,
    vault::{
        atomic_write, create_private_dir, decode_json, encode_json, read_bytes,
        reject_reparse_or_symlink, remove_file, resolved_path, within, OperationLock,
        PlatformCrypto, VaultCrypto,
    },
    CoreError,
};

use super::require_tx_clear;

pub(crate) mod live;
mod routes;

pub(crate) const TOKEN_PATH: &str = "antigravity-cli/antigravity-oauth-token";
pub(crate) const JETSKI_TOKEN_PATH: &str = "jetski-standalone-oauth-token";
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
            .filter(|slot| !token.conflicts_with(&slot.token_payload))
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
        let slot = self.slot_mut(id)?;
        if token.conflicts_with(&slot.token_payload) {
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
    ) -> Result<(), CoreError> {
        let hash = refresh_hash(previous);
        if refresh_hash(&written) != hash {
            self.stash_refresh(self.pending_source(&hash), Some(id), written)
        } else {
            self.update_token(id, written)
        }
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
                                    && s.token_payload.same_route(&previous.token_payload)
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
        let Some(bytes) = read_bytes(&self.path(), true)? else {
            return Ok(None);
        };
        let mut vault: AgyVault =
            decode_json(&self.crypto.decrypt(&bytes)?, "AGY credential vault")?;
        vault.restore_routes();
        Ok(Some(vault))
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
    atomic_write(&dir.join(TOKEN_PATH), &encode_json(token)?)
}

pub(crate) fn read_isolated_token(dir: &Path) -> Result<Option<AgyOAuthTokenFile>, CoreError> {
    read_bytes(&dir.join(TOKEN_PATH), true)?
        .as_deref()
        .map(parse_cli_token)
        .transpose()
}

pub(crate) fn preserve_isolated_dir(dir: TempDir, error: CoreError) -> CoreError {
    CoreError::Internal(format!("Could not preserve AGY credentials in the vault. The private directory was retained at {}. {error}", dir.keep().display()))
}

pub(crate) fn read_active_token(paths: &Paths) -> Result<Option<Vec<u8>>, CoreError> {
    #[cfg(windows)]
    return read_windows_token(paths, &super::windows::RealWindowsCredStore);
    #[cfg(unix)]
    read_file_token(paths)
}

pub(super) fn read_windows_token(
    paths: &Paths,
    store: &dyn super::windows::WindowsCredStore,
) -> Result<Option<Vec<u8>>, CoreError> {
    if std::env::var_os("AGY_CLI_FORCE_FILE_TOKEN_STORAGE").as_deref() != Some(OsStr::new("1")) {
        if let Some(bytes) = store
            .read(super::windows::CREDENTIAL_TARGET)?
            .filter(|bytes| !bytes.is_empty())
        {
            return Ok(Some(bytes));
        }
    }
    read_file_token(paths)
}

pub(super) fn read_file_token(paths: &Paths) -> Result<Option<Vec<u8>>, CoreError> {
    let gemini = paths.gemini_dir();
    for path in [TOKEN_PATH, JETSKI_TOKEN_PATH] {
        if let Some(bytes) = read_bytes(&gemini.join(path), true)?.filter(|bytes| !bytes.is_empty())
        {
            return Ok(Some(bytes));
        }
    }
    Ok(None)
}

fn display_identity(paths: &Paths) -> Result<(AgyVault, live::Live, bool), CoreError> {
    let store = AgyStore::new(paths);
    let vault = store.load()?;
    let raw = read_active_token(paths)?;
    let mut live = live::Live::from_file(&vault, raw.as_deref());
    if raw.is_some() {
        if let Ok(binary) = super::quota::resolve_binary(None) {
            live.observe(&store, &vault, &binary, 3);
        }
    }
    Ok((vault, live, raw.is_some()))
}

pub fn active_alias(paths: &Paths) -> Result<Option<String>, CoreError> {
    let (_, live, present) = display_identity(paths)?;
    Ok(present.then(|| {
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
    let (vault, live, present) = display_identity(paths)?;
    Ok(display_entries(&vault, live, present))
}

/// Read saved slots and the live file without invoking an external provider.
pub(crate) fn accounts_from_disk(paths: &Paths) -> Result<Vec<AccountEntry>, CoreError> {
    let vault = AgyStore::new(paths).load()?;
    let raw = read_active_token(paths)?;
    Ok(account_entries(&vault, raw))
}

fn account_entries(vault: &AgyVault, live: Option<Vec<u8>>) -> Vec<AccountEntry> {
    display_entries(
        vault,
        live::Live::from_file(vault, live.as_deref()),
        live.is_some(),
    )
}

fn display_entries(vault: &AgyVault, live: live::Live, present: bool) -> Vec<AccountEntry> {
    let matching = live.account;
    let live_token = live.token;
    let mut entries: Vec<_> = vault
        .visible_accounts()
        .iter()
        .map(|account| {
            let active = matching
                .as_ref()
                .is_some_and(|live| live.alias == account.alias);
            let metadata = live_token.as_ref().filter(|_| active).or_else(|| {
                vault
                    .preferred_route(account)
                    .map(|slot| &slot.token_payload)
            });
            account_entry(&account.alias, Some(&account.email), active, metadata)
        })
        .collect();
    if present && matching.is_none() {
        let parsed = live_token;
        let email = parsed
            .as_ref()
            .map(|token| token.id_token_email.as_str())
            .filter(|email| !email.is_empty());
        entries.push(account_entry("active", email, true, parsed.as_ref()));
    }
    entries
}

fn account_entry(
    alias: &str,
    email: Option<&str>,
    active: bool,
    metadata: Option<&AgyOAuthTokenFile>,
) -> AccountEntry {
    AccountEntry {
        provider: AccountProvider::Agy,
        alias: alias.into(),
        scope: None,
        codex_home: None,
        email: email.filter(|email| !email.is_empty()).map(str::to_owned),
        active,
        auth_method: metadata.and_then(|token| token.auth_method_str().map(str::to_owned)),
        project_id: metadata.and_then(|token| token.project_id.clone()),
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
        verified: None,
        action_required: None,
        action_url: None,
        action_email: None,
    }
}

pub(crate) fn save_if_new(paths: &Paths) -> Result<Option<String>, CoreError> {
    let store = AgyStore::new(paths);
    let _lock = store.lock_clear()?;
    let Some(raw) = read_active_token(paths)? else {
        return Ok(None);
    };
    let token = parse_cli_token(&raw)?;
    let mut vault = store.load()?;
    let sub = token_sub(&token);
    let fingerprint = refresh_hash(&token);
    if token.id_token_email.is_empty() || (token.is_business() && token.project_id.is_none()) {
        return Err(CoreError::blocked(
            "Confirm the AGY identity and billing route before saving",
        ));
    }
    // Never replace a known route, revive a revoked identity or relabel a rotated token.
    if vault.pending_refresh.contains_key(&fingerprint)
        || vault.active_slot(&raw, &token).is_some()
        || vault.credentials.iter().any(|s| {
            s.refresh_hash == fingerprint
                || (s.account_sub == sub && s.token_payload.same_route(&token))
        })
        || vault.accounts.iter().any(|a| {
            (a.sub == sub && (a.disabled || a.status == AccountStatus::Revoked))
                || (a.email.eq_ignore_ascii_case(&token.id_token_email)
                    && a.sub != sub
                    && (a.sub.starts_with("unverified:") || sub.starts_with("unverified:")))
        })
    {
        return Ok(None);
    }
    let alias = register(&mut vault, token, None, CredentialSource::DeviceCapture)?;
    if read_active_token(paths)?.as_ref() != Some(&raw) {
        return Err(CoreError::blocked(
            "The AGY login changed during automatic save",
        ));
    }
    store.save(&vault)?;
    Ok(Some(alias))
}

pub fn save(paths: &Paths, alias: &str) -> Result<AccountActionData, CoreError> {
    let store = AgyStore::new(paths);
    let _lock = store.lock_clear()?;
    let raw = read_active_token(paths)?.ok_or_else(|| {
        CoreError::CredentialInvalid("No active AGY credentials were found".into())
    })?;
    save_live(&store, &raw, alias)
}

fn save_live(
    store: &AgyStore<'_>,
    raw: &[u8],
    alias: &str,
) -> Result<AccountActionData, CoreError> {
    let token = parse_cli_token(raw)?;
    let mut vault = store.load()?;
    let found = vault.active_slot(raw, &token);
    let sub = found.map_or_else(|| token_sub(&token), |slot| slot.account_sub.clone());
    let outgoing = found.map(|slot| slot.credential_id.clone());
    if let Some(id) = &outgoing {
        let _idle = store.check_slot_idle(id)?;
    }
    vault.ensure_account(&sub, &token.id_token_email, None, None)?;
    let id = vault.archive_outgoing_slot(&sub, outgoing.as_deref(), token.clone())?;
    vault.name_route(&id, Some(alias))?;
    vault.active = vault
        .slot(&id)
        .map(|slot| ActiveAgyRecord::new(slot, &token, raw));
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
    let alias = if source.is_dir() {
        import_tools(&mut vault, &source, alias)?
    } else {
        let raw = read_bytes(&source, false)?.expect("required import file");
        import_file(&mut vault, &raw, alias)?
    };
    store.save(&vault)?;
    Ok(action_data(AccountAction::Import, alias))
}

fn import_file(vault: &mut AgyVault, raw: &[u8], alias: Option<&str>) -> Result<String, CoreError> {
    let value: Value = decode_json(raw, "AGY token file")
        .map_err(|_| CoreError::CredentialInvalid("Invalid AGY token file".into()))?;
    let Some(entries) = value.as_array() else {
        return register(
            vault,
            parse_cli_token_value(&value)?,
            alias,
            CredentialSource::DeviceCapture,
        );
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
pub(crate) fn restore_missing(
    vault: &mut AgyVault,
    accounts: Vec<AgyAccount>,
    credentials: Vec<AgyCredentialSlot>,
) -> Result<usize, CoreError> {
    let mut source = BTreeMap::new();
    for account in accounts {
        validate_alias(&account.alias)?;
        if account.sub.is_empty() || source.insert(account.sub.clone(), account).is_some() {
            return Err(CoreError::CredentialInvalid(
                "Invalid AGY backup identity".into(),
            ));
        }
    }
    let previous = vault.credentials.len();
    let mut known: BTreeSet<_> = vault
        .credentials
        .iter()
        .map(|s| s.refresh_hash.clone())
        .chain(vault.pending_refresh.keys().cloned())
        .chain(vault.pending_refresh.values().map(refresh_hash))
        .collect();
    for mut slot in credentials {
        let owner = source
            .get(&slot.account_sub)
            .ok_or(CoreError::AgyIdentityMismatch)?;
        let token = &slot.token_payload;
        validate_alias(slot.alias(owner))?;
        if token.token.refresh_token.trim().is_empty()
            || refresh_hash(token) != slot.refresh_hash
            || token
                .id_token
                .as_deref()
                .and_then(extract_jwt_sub)
                .is_some_and(|sub| sub != owner.sub)
        {
            return Err(CoreError::AgyIdentityMismatch);
        }
        if !known.insert(slot.refresh_hash.clone()) {
            continue;
        }
        let existing = vault.accounts.iter().find(|a| a.sub == owner.sub);
        if existing.is_some_and(|a| {
            a.disabled != owner.disabled
                || (a.status == AccountStatus::Revoked) != (owner.status == AccountStatus::Revoked)
        }) || vault.accounts.iter().any(|a| {
            a.sub != owner.sub
                && same_name(&a.email, &owner.email)
                && (a.sub.starts_with("unverified:") || owner.sub.starts_with("unverified:"))
        }) {
            continue;
        }
        let same_route = |s: &&AgyCredentialSlot| {
            s.account_sub == owner.sub && s.token_payload.same_route(token)
        };
        if let Some(saved) = vault.credentials.iter().find(same_route) {
            slot.selector.clone_from(&saved.selector);
            // Keep the preferred credential already on this device. A revoked
            // route cannot be brought back by importing an older backup.
            let local = vault.credentials[..previous].iter().filter(same_route);
            if local.clone().next().is_some() && slot.health != CredentialHealth::Revoked {
                let Some(earliest) = local
                    .filter(|s| s.health != CredentialHealth::Revoked)
                    .map(|s| s.updated_at)
                    .min()
                    .and_then(|t| t.checked_sub(1))
                else {
                    continue;
                };
                slot.health = CredentialHealth::Unverified;
                slot.updated_at = slot.updated_at.min(earliest);
                slot.last_verified_at = 0;
            }
        } else {
            let alias = slot.alias(owner).to_owned();
            if vault.check_alias(&alias, &owner.sub).is_err()
                || (existing.is_some_and(|a| same_name(&a.alias, &alias))
                    && vault
                        .credentials
                        .iter()
                        .any(|s| s.account_sub == owner.sub && s.selector.is_none()))
            {
                continue;
            }
            if existing.is_none() {
                if vault.check_alias(&owner.alias, &owner.sub).is_err() {
                    continue;
                }
                vault.accounts.push(owner.clone());
            } else if existing.is_some_and(|a| !same_name(&a.alias, &alias)) {
                slot.selector = Some(alias);
            }
        }
        slot.credential_id = new_credential_id();
        vault.credentials.push(slot);
    }
    Ok(vault.credentials.len() - previous)
}

fn register(
    vault: &mut AgyVault,
    token: AgyOAuthTokenFile,
    alias: Option<&str>,
    source: CredentialSource,
) -> Result<String, CoreError> {
    let sub = token_sub(&token);
    vault.ensure_account(&sub, &token.id_token_email, None, None)?;
    let hash = refresh_hash(&token);
    let matched = vault.matching_slot(Some(&sub), &hash).or_else(|| {
        let pending = vault.pending_refresh.get(&hash)?;
        vault.matching_slot(Some(&sub), &refresh_hash(pending))
    });
    let id = match matched {
        Some(slot) if token.conflicts_with(&slot.token_payload) => {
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
) -> Result<String, CoreError> {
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
) -> Result<String, CoreError> {
    if imported.is_empty() {
        return Err(CoreError::CredentialInvalid(
            "Antigravity Tools export has no usable credentials".into(),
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
        return Ok(alias.into());
    }
    Ok(imported.into_values().collect::<Vec<_>>().join(", "))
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
        } else if !home.join(TOKEN_PATH).try_exists()? {
            // A retry may find an empty directory after the token was removed.
            homes.insert(home, false);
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

    /// Interactive login. Runners that only verify credentials keep this unimplemented.
    fn login(&self, _gemini_dir: &Path, _json: bool) -> Result<(), CoreError> {
        Err(CoreError::NotImplemented(
            "This AGY runner cannot run an interactive login".into(),
        ))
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
    fn refresh(&self, gemini_dir: &Path) -> Result<(), CoreError> {
        let mut command = isolated_command(self.binary, gemini_dir);
        command.arg("models");
        let (success, stdout, stderr) =
            crate::process::output_with_stderr(&mut command, "AGY credential refresh", 60)?;
        let json = serde_json::from_slice(&stdout).ok();
        if let Some(error) = classify_account_action(&stdout, &stderr, json.as_ref()) {
            return Err(error);
        }
        if success {
            return Ok(());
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
        match headless::login_command_for(&mut command, json, "AGY login") {
            Err(CoreError::LoginProviderExit) if read_login_token(gemini_dir)?.is_some() => {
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
    {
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
    #[cfg(windows)]
    {
        // Probe-verified on agy 1.5.28: keeps the CLI on file token storage instead of
        // Windows Credential Manager (`gemini:antigravity`).
        command.env("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1");
    }
    command
}

impl AgyStore<'_> {
    /// Run the native refresh in a private directory while holding the operation lock.
    /// Any rotated refresh token is committed before the userinfo request.
    pub fn verify_in_isolated_dir(
        &self,
        vault: &mut AgyVault,
        mut candidate: AgyOAuthTokenFile,
        credential_id: Option<&str>,
        expected: &AgyIdentity,
        runner: &dyn AgyCliRunner,
        userinfo: &dyn UserInfoClient,
    ) -> Result<(AgyOAuthTokenFile, AgyIdentity), CoreError> {
        let fingerprint = refresh_hash(&candidate);
        let source_hash = vault.pending_source(&fingerprint);
        if let Some(id) = credential_id {
            let slot = vault.slot(id).ok_or_else(|| {
                CoreError::InvalidArgs("AGY credential slot does not exist".into())
            })?;
            if slot.refresh_hash != fingerprint {
                return Err(CoreError::InvalidArgs(
                    "AGY refresh token does not match the selected slot".into(),
                ));
            }
        } else if let Some(pending) = vault.pending_refresh.get(&source_hash) {
            candidate = pending.clone();
        }
        let dir = self.isolated_dir("verify-")?;
        for attempt in 0..2 {
            // AGY may rewrite the credential without its optional metadata, so merge
            // against the token this attempt actually started from: a retry must keep
            // metadata an earlier rotation reported.
            let attempt_metadata = candidate.clone();
            let original_hash = refresh_hash(&candidate);
            candidate.token.access_token.clear();
            candidate.token.expiry = EXPIRED.into();
            write_isolated_token(dir.path(), &candidate)?;
            let run = catch_unwind(AssertUnwindSafe(|| runner.refresh(dir.path())));
            let written = (|| {
                let mut written = read_isolated_token(dir.path())?;
                if let Some(token) = written
                    .as_mut()
                    .filter(|token| refresh_hash(token) != original_hash)
                {
                    // Commit the rotation with its metadata before userinfo can fail.
                    merge_token_metadata(token, &attempt_metadata);
                    vault.stash_refresh(source_hash.clone(), credential_id, token.clone())?;
                    if let Some(id) = credential_id {
                        let slot = vault.slot_mut(id)?;
                        slot.health = CredentialHealth::Unverified;
                        let sub = slot.account_sub.clone();
                        vault.update_status(&sub);
                    }
                    self.save(vault)?;
                }
                Ok::<_, CoreError>(written)
            })();
            let written = match written {
                Ok(written) => written,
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
            match result {
                Ok(()) => {
                    let mut token = written
                        .filter(|token| !token.token.access_token.is_empty())
                        .ok_or_else(|| {
                            CoreError::CommandFailed(
                                "AGY did not write a refreshed access token".into(),
                            )
                        })?;
                    merge_token_metadata(&mut token, &attempt_metadata);
                    let identity = userinfo.userinfo(&token.token.access_token)?;
                    if identity.sub.trim().is_empty()
                        || identity.email.trim().is_empty()
                        || identity.sub.starts_with("unverified:")
                        || !expected.sub.is_empty()
                            && !expected.sub.starts_with("unverified:")
                            && expected.sub != identity.sub
                        || !expected.email.is_empty()
                            && !same_name(&expected.email, &identity.email)
                    {
                        return Err(CoreError::AgyIdentityMismatch);
                    }
                    token.id_token_email.clone_from(&identity.email);
                    return Ok((token, identity));
                }
                Err(CoreError::CredentialInvalid(_)) if attempt == 0 => {
                    if let Some(mut token) = written {
                        // Retry from the token this attempt wrote, metadata included.
                        merge_token_metadata(&mut token, &attempt_metadata);
                        candidate = token;
                    }
                    thread::sleep(Duration::from_millis(500));
                }
                Err(error) => return Err(error),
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
        let pending_key = vault.pending_source(&slot.refresh_hash);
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
        vault.pending_refresh.remove(&pending_key);
        self.save(vault)?;
        Ok(identity)
    }
}

pub fn verify_with(
    paths: &Paths,
    alias: &str,
    runner: &dyn AgyCliRunner,
    userinfo: &dyn UserInfoClient,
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
    let id = vault.resolve_slot(alias, &sub)?.credential_id.clone();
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
    verify_with(
        paths,
        alias,
        &NativeAgyRunner { binary: &binary },
        &GoogleUserInfo,
    )
}

pub fn login(paths: &Paths, alias: &str, json: bool) -> Result<AccountActionData, CoreError> {
    let store = AgyStore::new(paths);
    let _lock = store.lock_clear()?;
    validate_alias(alias)?;
    let binary = super::quota::resolve_binary(None)?;
    login_with(&store, alias, json, &NativeAgyRunner { binary: &binary })
}

fn read_login_token(dir: &Path) -> Result<Option<AgyOAuthTokenFile>, CoreError> {
    // Only this fresh sign-in directory belongs to the login attempt. Never
    // fall back to the ambient Credential Manager or an earlier active login.
    for path in [TOKEN_PATH, JETSKI_TOKEN_PATH] {
        if let Some(raw) = read_bytes(&dir.join(path), true)?.filter(|b| !b.is_empty()) {
            return parse_cli_token(&raw).map(Some);
        }
    }
    Ok(None)
}

fn login_with(
    store: &AgyStore<'_>,
    alias: &str,
    json: bool,
    runner: &dyn AgyCliRunner,
) -> Result<AccountActionData, CoreError> {
    let mut vault = store.load()?;
    let dir = store.isolated_dir("login-")?;
    runner.login(dir.path(), json)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let token = loop {
        if let Some(token) = read_login_token(dir.path())? {
            break token;
        }
        if Instant::now() >= deadline {
            return Err(CoreError::LoginNoCredential);
        }
        thread::sleep(Duration::from_millis(80));
    };
    let alias = register(
        &mut vault,
        token,
        Some(alias),
        CredentialSource::NativeAgyLogin,
    )?;
    store
        .save(&vault)
        .map_err(|error| preserve_isolated_dir(dir, error).login_save())?;
    Ok(action_data(AccountAction::Login, alias))
}

/// A prepared isolated AGY home for one `acct run agy` invocation.
struct RunPlan {
    slot: AgyCredentialSlot,
    dir: PathBuf,
    _home_lock: OperationLock,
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

fn lock_present_conversations(home: &Path) -> Result<Vec<OperationLock>, CoreError> {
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
    let written = read_isolated_token(&dir)?.ok_or_else(|| {
        CoreError::RecoveryRequired(
            "Missing AGY child token. Preserve the home for recovery".into(),
        )
    })?;
    if written != slot.token_payload && before != sha256(&encode_json(slot)?).as_bytes() {
        return Err(CoreError::RecoveryRequired(
            "AGY slot changed. Preserve the isolated home for manual recovery".into(),
        ));
    }
    let plan = RunPlan {
        slot: slot.clone(),
        dir,
        _home_lock: home_lock,
    };
    drop(lock);
    finish_run(&store, &plan)?;
    remove_file(&marker)?;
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
    run_configured(paths, target, no_job_bind, args, Some(seconds))
}

fn run_configured(
    paths: &Paths,
    target: RunTarget<'_>,
    no_job_bind: bool,
    args: &[OsString],
    seconds: Option<u64>,
) -> Result<RunResult, CoreError> {
    let (program, rest) = args
        .split_first()
        .ok_or_else(|| CoreError::InvalidArgs("A child command is required".into()))?;
    if has_gemini_dir(rest) {
        return Err(CoreError::InvalidArgs(
            "acct run agy manages --gemini_dir. Remove it from the child arguments".into(),
        ));
    }
    let store = AgyStore::new(paths);
    let plan = prepare_run(paths, &store, target)?;
    let mut command = crate::process::command_for(program);
    let native = is_agy_program(program.as_os_str());
    if native {
        // `agy.exe` rejects `--gemini_dir` after the subcommand, so it goes first.
        command.arg(gemini_flag(&plan.dir));
        #[cfg(windows)]
        command.env("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1");
    }
    command.args(rest);
    command.stdin(Stdio::inherit());
    let marker = plan.dir.join(RUN_PENDING);
    atomic_write(&marker, sha256(&encode_json(&plan.slot)?).as_bytes())?;
    let child = watchdog::run(
        &mut command,
        no_job_bind,
        seconds.map(Duration::from_secs),
        native.then_some(&plan.dir),
    );
    if let Err(error @ CoreError::RecoveryRequired(_)) = child {
        return Err(error);
    }
    // A daemon may have detached and closed its inherited pipes. If AGY still
    // owns a presence lock, leave the marker and the rotating child token intact.
    let _presence = lock_present_conversations(&plan.dir).map_err(|_| CoreError::RecoveryRequired(
        "Cannot confirm AGY stopped writing. Stop all writers, then use acct jobs recover-agy --confirmed-stopped <slot>".into()
    ))?;
    let token_persistence_error = finish_run(&store, &plan)
        .and_then(|_| remove_file(&marker))
        .err();
    let (exit_code, ids) = child.map_err(|error| match &token_persistence_error {
        Some(persistence) => CoreError::CommandFailed(format!(
            "AGY child execution or capture failed. {error}. Could not persist AGY credentials. {persistence}"
        )),
        None => error,
    })?;
    Ok(RunResult {
        exit_code,
        binding_error: bind_run_jobs(&store, &plan, ids).err(),
        token_persistence_error,
    })
}

/// Release the vault lock before spawning, but keep the home locked through writeback.
fn prepare_run(
    paths: &Paths,
    store: &AgyStore<'_>,
    target: RunTarget<'_>,
) -> Result<RunPlan, CoreError> {
    let _lock = store.lock_clear()?;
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
                .flatten()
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
    let home_lock = lock_run_home(&root, &slot.credential_id)?;
    let name = managed_home_name(&slot.credential_id);
    let dir = resolve_run_home(&root, &name)?;
    if let Some(legacy) = legacy {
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
    if read_isolated_token(&dir)?.as_ref() != Some(&slot.token_payload) {
        write_isolated_token(&dir, &slot.token_payload)?;
    }
    Ok(RunPlan {
        slot: slot.clone(),
        dir,
        _home_lock: home_lock,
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
fn finish_run(store: &AgyStore<'_>, plan: &RunPlan) -> Result<(), CoreError> {
    let Some(written) = read_isolated_token(&plan.dir)? else {
        return Ok(());
    };
    if written == plan.slot.token_payload {
        return Ok(());
    }
    let result = (|| {
        let _lock = lock_run_writeback(store)?;
        let mut vault = store.load()?;
        let id = &plan.slot.credential_id;
        if vault.slot(id) != Some(&plan.slot) {
            return Err(CoreError::blocked(
                "The AGY vault slot changed while the child was running",
            ));
        }
        let token = &plan.slot.token_payload;
        let written_sub = written.id_token.as_deref().and_then(extract_jwt_sub);
        let identity_matches = match (verified_sub(&plan.slot.account_sub), written_sub) {
            (Some(expected), Some(actual)) => expected == actual,
            _ => {
                token.id_token_email.is_empty()
                    || written.id_token_email.is_empty()
                    || same_name(&token.id_token_email, &written.id_token_email)
            }
        };
        let refresh = refresh_hash(&written);
        if !identity_matches
            || written.conflicts_with(token)
            || refresh != plan.slot.refresh_hash
                && vault
                    .credentials
                    .iter()
                    .any(|slot| slot.credential_id != *id && slot.refresh_hash == refresh)
        {
            return Err(CoreError::AgyIdentityMismatch);
        }
        let mut persisted = written.clone();
        merge_token_metadata(&mut persisted, token);
        vault.record_isolated_token(id, token, persisted)?;
        store.save(&vault)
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
            plan.dir.join(TOKEN_PATH).display()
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
