//! Only explicitly whitelisted, bounded, read-only peer records cross the wire.
use crate::{Error, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    io::{Read, Write},
    net::SocketAddr,
};
use zeroize::Zeroize;

pub const VERSION: u16 = 1;
pub const MAX_FRAME: usize = 64 * 1024;
pub const MAX_ACCOUNTS: usize = 256;
pub const MAX_PEERS: usize = 64;
pub const FRESH_SECONDS: u64 = 60;
pub const MAX_INVITE_SECONDS: u64 = 600;

// Version-1 peer records deny unknown fields. These reserved display-only
// strings carry the privacy state without changing the wire shape. They are
// not account IDs, project IDs, regions, or reusable selection keys.
pub const HIDDEN_ALIAS_PREFIX: &str = "[隐藏别名 #";
pub const HIDDEN_PROJECT_ID: &str = "[项目 ID 已隐藏]";
pub const HIDDEN_PROJECT_NAME: &str = "[项目备注已隐藏]";
pub const HIDDEN_LOCATION: &str = "[地区已隐藏]";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DisplayPrivacySummary {
    pub hidden_aliases: usize,
    pub hidden_project_ids: usize,
    pub hidden_project_names: usize,
    pub hidden_locations: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerProvider {
    Codex,
    Agy,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerScope {
    Desktop,
    Headless,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAccount {
    pub provider: PeerProvider,
    pub scope: PeerScope,
    pub alias: String,
    pub active: bool,
    pub project_id: Option<String>,
    pub project_name: Option<String>,
    pub location: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerErrorCode {
    Unavailable,
    NotInstalled,
    Blocked,
    Failed,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderError {
    pub provider: PeerProvider,
    pub code: PeerErrorCode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerHarness {
    Codex,
    Agy,
    Pi,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerActivityState {
    /// A LoginFerry-managed activity is known busy.
    ManagedBusy,
    /// A harness process is present, NOT proof of an active turn/session.
    ProcessPresent,
    /// An idle observation, NOT proof that no external task exists.
    IdleObserved,
    Unknown,
    NotInstalled,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerActivity {
    pub harness: PeerHarness,
    pub state: PeerActivityState,
    pub process_count: Option<u32>,
    pub managed_busy: Option<bool>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSnapshot {
    pub os: String,
    pub arch: String,
    pub acct_version: String,
    pub accounts: Vec<PeerAccount>,
    pub provider_errors: Vec<ProviderError>,
    /// Missing/empty is unknown, not idle; contains no PIDs, args or paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub activities: Vec<PeerActivity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerDevice {
    pub id: String,
    pub name: String,
    pub last_seen: Option<u64>,
    pub online: bool,
    pub snapshot: Option<AgentSnapshot>,
    pub revoked: bool,
    pub client_fingerprint: String,
    pub revision: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostOverview {
    pub host_id: String,
    pub name: String,
    pub endpoint: SocketAddr,
    pub running: bool,
    pub devices: Vec<PeerDevice>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invitation {
    pub version: u16,
    pub host_id: String,
    pub endpoint: SocketAddr,
    pub host_ca_der: String,
    pub host_fingerprint: String,
    pub device_id: String,
    pub expires_at: u64,
    pub secret: String,
}
impl Drop for Invitation {
    fn drop(&mut self) {
        self.secret.zeroize()
    }
}
impl std::fmt::Debug for Invitation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Invitation")
            .field("host_id", &self.host_id)
            .field("device_id", &self.device_id)
            .field("expires_at", &self.expires_at)
            .field("secret", &"[redacted]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinReceipt {
    pub host_id: String,
    pub device_id: String,
    pub client_fingerprint: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatReceipt {
    pub host_id: String,
    pub device_id: String,
    pub client_fingerprint: String,
    pub received_at: u64,
    pub revision: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Request {
    Join {
        version: u16,
        host_id: String,
        device_id: String,
        secret: String,
        csr: String,
    },
    Heartbeat {
        version: u16,
        host_id: String,
        device_id: String,
        snapshot: AgentSnapshot,
    },
}
impl Drop for Request {
    fn drop(&mut self) {
        if let Self::Join { secret, .. } = self {
            secret.zeroize()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Failure {
    InvalidRequest,
    WrongHost,
    InviteRejected,
    Unauthorized,
    Revoked,
    Busy,
    Persistence,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Reply {
    Joined {
        receipt: JoinReceipt,
        client_cert_der: String,
    },
    Heartbeat {
        receipt: HeartbeatReceipt,
    },
    Rejected {
        code: Failure,
    },
}

pub(crate) fn id_valid(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn label_valid(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}
/// Roster data must not double as an address, path, email, URL or raw
/// authentication error. A user-defined alias itself can still be sensitive;
/// this is intentionally a positive field/size boundary, not a claim that
/// arbitrary text can be reliably classified as non-secret.
fn roster_label_valid(s: &str, max: usize) -> bool {
    label_valid(s, max) && s.trim() == s && !s.bytes().any(|b| matches!(b, b'@' | b':' | b'/' | 92))
}

/// Ordinary display labels only. This deliberately narrows the previous wire
/// validator without rejecting legacy heartbeats. It cannot prove that any
/// arbitrary human alias is non-sensitive; recognize opaque IDs/secret patterns
/// and never share free-form project notes. The Agent also compares the label
/// against known private fields in the source account before transmitting it.
pub fn display_label_safe(s: &str, max: usize) -> bool {
    if !roster_label_valid(s, max)
        || s.starts_with(HIDDEN_ALIAS_PREFIX)
        || !s.chars().all(|c| {
            c.is_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-' | '+' | '(' | ')' | '[' | ']')
        })
    {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    if [
        "private key",
        "bearer ",
        "refresh_token ",
        "access_token ",
        "id_token ",
        "api_key ",
        "password ",
        "authorization ",
        "secret ",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
    {
        return false;
    }
    !s.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.'))
        .any(|word| {
            let hex = word.bytes().filter(|&b| b != b'-').collect::<Vec<_>>();
            let opaque_hex = hex.len() >= 16 && hex.iter().all(u8::is_ascii_hexdigit);
            opaque_hex
                || [
                    "sk-",
                    "ghp_",
                    "gho_",
                    "ghu_",
                    "ghs_",
                    "ghr_",
                    "github_pat_",
                    "AIza",
                    "ya29.",
                    "AKIA",
                    "ASIA",
                    "xoxb-",
                    "xoxp-",
                ]
                .iter()
                .any(|prefix| word.starts_with(prefix))
                || (word.starts_with("eyJ") && word.matches('.').count() >= 2)
                || word
                    .split(|c: char| !c.is_ascii_hexdigit())
                    .any(|p| p.len() >= 16)
        })
}

fn project_id_safe(s: &str) -> bool {
    display_label_safe(s, 128)
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
fn identifier_valid(s: &str, max: usize) -> bool {
    label_valid(s, max)
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'+'))
}
impl PeerAccount {
    pub fn alias_hidden(&self) -> bool {
        self.alias.starts_with(HIDDEN_ALIAS_PREFIX)
    }

    pub fn validate(&self) -> Result<()> {
        if (self.provider == PeerProvider::Agy && self.scope != PeerScope::Desktop)
            || (self.provider == PeerProvider::Codex
                && (self.project_id.is_some()
                    || self.project_name.is_some()
                    || self.location.is_some()))
            || !roster_label_valid(&self.alias, 128)
            || ![&self.project_id, &self.project_name, &self.location]
                .into_iter()
                .all(|v| v.as_ref().is_none_or(|s| roster_label_valid(s, 256)))
        {
            return Err(Error::InvalidRequest);
        }
        Ok(())
    }
}
pub(crate) fn bind_valid(endpoint: SocketAddr) -> bool {
    // No DNS, wildcard, multicast, global IPv4 or global IPv6. In particular
    // IPv4-mapped IPv6 isn't accepted as an alternate spelling of a public IP.
    match endpoint.ip() {
        std::net::IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
        std::net::IpAddr::V6(ip) => ip.is_loopback() || (ip.segments()[0] & 0xfe00 == 0xfc00),
    }
}
impl AgentSnapshot {
    fn block_display_provider(&mut self, provider: PeerProvider) {
        self.accounts.retain(|a| a.provider != provider);
        if !self.provider_errors.iter().any(|e| e.provider == provider) {
            self.provider_errors.push(ProviderError {
                provider,
                code: PeerErrorCode::Blocked,
            });
        }
    }

    /// Redact existing and newly received version-1 display fields. Ordinals
    /// are per-provider/scope positions, not durable identities; a changed
    /// roster may renumber them. This operation is idempotent on a snapshot.
    pub fn redact_display_fields(&mut self) {
        // A legacy sender may have sent an ambiguous roster. A duplicate
        // display name alone isn't an identity; hide the colliding labels.
        // Exact duplicate records and multiple active claims are contradictory.
        for provider in [PeerProvider::Codex, PeerProvider::Agy] {
            let mut active = [0usize; 2];
            let ambiguous = self
                .accounts
                .iter()
                .enumerate()
                .filter(|(_, a)| a.provider == provider)
                .any(|(i, a)| {
                    let scope = usize::from(a.scope == PeerScope::Headless);
                    active[scope] += usize::from(a.active);
                    active[scope] > 1 || self.accounts[..i].contains(a)
                });
            if ambiguous {
                self.block_display_provider(provider);
            }
        }
        let group = |a: &PeerAccount| match (a.provider, a.scope) {
            (PeerProvider::Codex, PeerScope::Desktop) => 0,
            (PeerProvider::Codex, PeerScope::Headless) => 1,
            (PeerProvider::Agy, _) => 2,
        };
        let windows = self.os == "windows";
        let key = |a: &PeerAccount| {
            let index = group(a);
            (
                index,
                if index == 2 || (index == 1 && windows) {
                    a.alias.to_ascii_lowercase()
                } else {
                    a.alias.clone()
                },
            )
        };
        let mut counts = std::collections::HashMap::<(usize, String), usize>::new();
        for a in &self.accounts {
            *counts.entry(key(a)).or_default() += 1;
        }
        let mut positions = [0usize; 3];
        for a in &mut self.accounts {
            let k = key(a);
            let index = k.0;
            positions[index] += 1;
            if counts[&k] > 1 || !display_label_safe(&a.alias, 128) {
                a.alias = format!("{HIDDEN_ALIAS_PREFIX}{}]", positions[index]);
            }
            if a.provider != PeerProvider::Agy {
                continue;
            }
            if let Some(id) = &mut a.project_id {
                if !project_id_safe(id) {
                    *id = HIDDEN_PROJECT_ID.into();
                }
            }
            if let Some(name) = &mut a.project_name {
                *name = HIDDEN_PROJECT_NAME.into();
            }
            if let Some(region) = &mut a.location {
                if !["global", "us", "eu"]
                    .iter()
                    .any(|v| region.eq_ignore_ascii_case(v))
                {
                    *region = HIDDEN_LOCATION.into();
                } else {
                    region.make_ascii_lowercase();
                }
            }
        }
        // Replacing a one-character value with an explicit privacy marker
        // may expand a legacy record; retain the same bounded frame policy.
        for provider in [PeerProvider::Agy, PeerProvider::Codex] {
            if serde_json::to_vec(self).is_ok_and(|bytes| bytes.len() <= MAX_FRAME - 1024) {
                break;
            }
            if self.accounts.iter().any(|a| a.provider == provider) {
                self.block_display_provider(provider);
            }
        }
    }

    pub fn display_privacy(&self) -> DisplayPrivacySummary {
        let mut counts = DisplayPrivacySummary::default();
        for a in &self.accounts {
            counts.hidden_aliases += usize::from(a.alias_hidden());
            counts.hidden_project_ids +=
                usize::from(a.project_id.as_deref() == Some(HIDDEN_PROJECT_ID));
            counts.hidden_project_names +=
                usize::from(a.project_name.as_deref() == Some(HIDDEN_PROJECT_NAME));
            counts.hidden_locations += usize::from(a.location.as_deref() == Some(HIDDEN_LOCATION));
        }
        counts
    }

    pub fn validate(&self) -> Result<()> {
        let basic = identifier_valid(&self.os, 32)
            && identifier_valid(&self.arch, 32)
            && identifier_valid(&self.acct_version, 64)
            && self.accounts.len() <= MAX_ACCOUNTS
            && self.provider_errors.len() <= 2;
        let accounts = self.accounts.iter().all(|a| a.validate().is_ok());
        let errors = (self.provider_errors.len() != 2
            || self.provider_errors[0].provider != self.provider_errors[1].provider)
            && self
                .provider_errors
                .iter()
                .all(|e| !self.accounts.iter().any(|a| a.provider == e.provider));
        let mut harnesses = std::collections::HashSet::new();
        let activities = self.activities.len() <= 3
            && self.activities.iter().all(|a| {
                let contradiction = match a.state {
                    PeerActivityState::ManagedBusy => a.managed_busy == Some(false),
                    PeerActivityState::ProcessPresent => a.process_count == Some(0),
                    PeerActivityState::IdleObserved | PeerActivityState::NotInstalled => {
                        a.process_count.is_some_and(|n| n > 0) || a.managed_busy == Some(true)
                    }
                    PeerActivityState::Unknown => false,
                };
                harnesses.insert(a.harness) && !contradiction
            });
        if !basic || !accounts || !errors || !activities {
            return Err(Error::InvalidRequest);
        }
        // Limit serialized bytes, not only field counts; escaped strings can grow.
        if serde_json::to_vec(self)
            .map_err(|_| Error::InvalidRequest)?
            .len()
            > MAX_FRAME - 1024
        {
            return Err(Error::InvalidRequest);
        }
        Ok(())
    }
}
pub(crate) fn send<W: Write, T: Serialize>(stream: &mut W, value: &T) -> Result<()> {
    let data =
        zeroize::Zeroizing::new(serde_json::to_vec(value).map_err(|_| Error::InvalidRequest)?);
    if data.len() > MAX_FRAME || data.is_empty() {
        return Err(Error::InvalidRequest);
    }
    stream.write_all(&(data.len() as u32).to_be_bytes())?;
    stream.write_all(&data)?;
    stream.flush()?;
    Ok(())
}
pub(crate) fn receive<R: Read, T: DeserializeOwned>(stream: &mut R) -> Result<T> {
    let mut size = [0; 4];
    stream.read_exact(&mut size)?;
    let size = u32::from_be_bytes(size) as usize;
    if size == 0 || size > MAX_FRAME {
        return Err(Error::InvalidRequest);
    }
    let mut data = zeroize::Zeroizing::new(vec![0; size]);
    stream.read_exact(&mut data)?;
    serde_json::from_slice(&data).map_err(|_| Error::InvalidRequest)
}
