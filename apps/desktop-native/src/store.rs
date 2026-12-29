//! 桌面端自有数据持久化。
//!
//! 这里只保存桌面壳自己的配置：节点清单、界面偏好、操作时间线与 Magpie 标注文件。
//! 账号、凭据、事务与进程状态一律由 `acct` 持有，本模块不读取也不缓存它们。

use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use acct_protocol::{AccountProvider, MagpieAnnotation, MagpieAnnotationSource};
use acct_transport::{redact::redact_text, ManagedNode, NodeTarget};
use chrono::{SecondsFormat, Utc};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use thiserror::Error;

/// `operations.jsonl` 保留的最大条数。
pub const OPERATIONS_LIMIT: usize = 200;
/// 配额类调用的默认超时（秒）。
pub const DEFAULT_QUOTA_TIMEOUT_SECS: u64 = 120;
/// 默认本机节点标识。
pub const LOCAL_NODE_ID: &str = "local";
/// 默认本机节点显示名。
pub const LOCAL_NODE_NAME: &str = "本机 Windows";

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("无法确定桌面端数据目录（缺少 LOCALAPPDATA）")]
    MissingDataDir,
    #[error("无法读取 {path}：{source}")]
    Read { path: String, source: io::Error },
    #[error("无法写入 {path}：{source}")]
    Write { path: String, source: io::Error },
    #[error("无法解析 {path} 的 JSON 数据")]
    Json {
        path: String,
        source: serde_json::Error,
    },
    #[error("{0}")]
    InvalidAnnotations(String),
    #[error("{0}")]
    InvalidNode(String),
    #[error("自动保存已有待核对的操作，请先确认上一次保存的结果")]
    AutoSavePending,
    #[error("自动保存待核对记录损坏或格式未知，已保留原记录，请先人工核对")]
    AutoSaveMarkerInvalid,
    #[error("此供应商的自动保存仍在运行，请等待结果后再核对")]
    AutoSaveInFlight,
    #[error("自动保存的设备内存储位置或操作锁已变化，待核对记录保持原样")]
    AutoSaveReservationMismatch,
    #[error("SSH 接入核对记录未知、损坏或存储已变；保留原记录，请人工核对")]
    EnrollmentMarkerInvalid,
    #[error("另一客户端正在核对或接入 Agent；请稍后只读核对")]
    EnrollmentInFlight,
}

fn display(path: &Path) -> String {
    path.display().to_string()
}

/// 桌面端偏好；缺省字段全部有默认值，便于手工编辑 `preferences.json`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopPreferences {
    /// 本机 `acct` 可执行文件路径；`None` 表示按 transport 默认顺序查找。
    #[serde(default)]
    pub local_acct_bin: Option<String>,
    /// `magpie-annotations.toml` 的自定义路径；`None` 使用默认位置。
    #[serde(default)]
    pub magpie_annotations_path: Option<String>,
    /// 配额类调用的超时（秒）。
    #[serde(default = "default_quota_timeout_secs")]
    pub default_quota_timeout_secs: u64,
    /// 设备离线时是否展示上一次成功快照；默认关闭（设计文档 2.4）。
    #[serde(default = "offline_fallback_enabled")]
    pub offline_codex_fallback: bool,
    /// 账号邮箱 → Chrome profile 目录名。
    #[serde(default)]
    pub chrome_profile_overrides: BTreeMap<String, String>,
    /// 下载 `acct` 发布包的 GitHub 仓库（`owner/repo`）；`None` 交给 transport 自行推断。
    #[serde(default)]
    pub release_repo: Option<String>,
    #[serde(default)]
    pub auto_save_logins: bool,
    #[serde(default)]
    pub auto_quota: bool,
    #[serde(default = "default_quota_interval")]
    pub quota_interval_mins: u32,
    #[serde(default)]
    pub close_to_tray: bool,
    #[serde(default = "check_updates_by_default")]
    pub check_updates: bool,
}

fn default_quota_interval() -> u32 {
    30
}

fn check_updates_by_default() -> bool {
    true
}

fn default_quota_timeout_secs() -> u64 {
    DEFAULT_QUOTA_TIMEOUT_SECS
}

fn offline_fallback_enabled() -> bool {
    false
}

impl Default for DesktopPreferences {
    fn default() -> Self {
        Self {
            local_acct_bin: None,
            magpie_annotations_path: None,
            default_quota_timeout_secs: DEFAULT_QUOTA_TIMEOUT_SECS,
            offline_codex_fallback: false,
            chrome_profile_overrides: BTreeMap::new(),
            release_repo: None,
            auto_save_logins: false,
            auto_quota: false,
            quota_interval_mins: default_quota_interval(),
            close_to_tray: false,
            check_updates: check_updates_by_default(),
        }
    }
}

impl DesktopPreferences {
    /// 配置的 `acct` 路径；纯空白字符串视为未配置，非空白路径按原字节保留。
    pub fn local_acct_bin_path(&self) -> Option<PathBuf> {
        self.local_acct_bin
            .as_deref()
            .filter(|bin| !bin.trim().is_empty())
            .map(PathBuf::from)
    }

    /// 配额类调用的超时，至少 1 秒。
    pub fn quota_timeout_secs(&self) -> u64 {
        self.default_quota_timeout_secs.max(1)
    }

    /// 自定义 Magpie 标注文件路径；纯空白字符串视为未配置，非空白路径按原字节保留。
    pub fn magpie_annotations_override(&self) -> Option<PathBuf> {
        self.magpie_annotations_path
            .as_deref()
            .filter(|path| !path.trim().is_empty())
            .map(PathBuf::from)
    }

    /// 邮箱 → Chrome profile 目录：忽略大小写与首尾空白。
    pub fn chrome_profile_override(&self, email: &str) -> Option<&str> {
        let email = email.trim();
        self.chrome_profile_overrides
            .iter()
            .find(|(key, _)| key.trim().eq_ignore_ascii_case(email))
            .map(|(_, directory)| directory.as_str())
    }

    /// 发布仓库偏好；纯空白字符串视为未配置。
    pub fn release_repo_override(&self) -> Option<&str> {
        self.release_repo
            .as_deref()
            .map(str::trim)
            .filter(|repo| !repo.is_empty())
    }

    /// 邮箱统一小写后去重，使同一账号只有一条覆盖记录。
    pub fn normalized(mut self) -> Self {
        self.quota_interval_mins = self.quota_interval_mins.clamp(5, 1440);
        self.release_repo = self
            .release_repo
            .map(|repo| repo.trim().to_owned())
            .filter(|repo| !repo.is_empty());
        self.chrome_profile_overrides = self
            .chrome_profile_overrides
            .into_iter()
            .map(|(email, directory)| (email.trim().to_lowercase(), directory.trim().to_owned()))
            .filter(|(email, directory)| !email.is_empty() && !directory.is_empty())
            .collect();
        self
    }
}

/// 一条桌面操作记录；`summary` 与 `detail` 写入前统一脱敏。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationRecord {
    pub id: String,
    /// RFC 3339 时间戳（秒精度，UTC）。
    pub at: String,
    pub action: String,
    pub node_id: Option<String>,
    pub node_name: Option<String>,
    pub dry_run: bool,
    pub ok: bool,
    pub summary: String,
    pub detail: Option<String>,
}

impl OperationRecord {
    pub fn new(
        action: impl Into<String>,
        node: Option<&ManagedNode>,
        dry_run: bool,
        ok: bool,
        summary: impl Into<String>,
        detail: Option<String>,
    ) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            action: action.into(),
            node_id: node.map(|node| node.id.clone()),
            node_name: node.map(|node| node.name.clone()),
            dry_run,
            ok,
            summary: summary.into(),
            detail,
        }
    }

    /// 脱敏副本：外部输出或用户输入里的凭据不进入时间线。
    pub fn sanitized(&self) -> Self {
        let mut record = self.clone();
        record.action = redact_text(&self.action, &[]);
        record.node_id = self.node_id.as_deref().map(|id| redact_text(id, &[]));
        record.id = redact_text(&self.id, &[]);
        record.at = redact_text(&self.at, &[]);
        record.summary = redact_text(&self.summary, &[]);
        record.detail = self
            .detail
            .as_deref()
            .map(|detail| redact_text(detail, &[]));
        record.node_name = self.node_name.as_deref().map(|name| redact_text(name, &[]));
        record
    }
}

/// `get_magpie_annotations` / `save_magpie_annotations` 的返回体。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MagpieAnnotationsState {
    pub path: String,
    pub exists: bool,
    pub text: String,
    pub annotations: Vec<MagpieAnnotation>,
    pub error: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct NodesFile {
    #[serde(default)]
    nodes: Vec<ManagedNode>,
}

/// Only the fixed provider and pending bit may be persisted. No operation
/// diagnostics, device or account identity, or credential content belongs here.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AutoSaveMarker {
    version: u32,
    provider: AccountProvider,
    pending: bool,
}

/// A live, non-serializable reservation for one provider and this physical
/// store. The last Arc releases the OS lock; dropping never clears the durable
/// marker (a response may have been lost). A worker can retain a clone while
/// it may still execute, even if its model/channel disappears.
#[derive(Debug, Clone)]
pub struct AutoSaveReservation {
    provider: AccountProvider,
    root: PathBuf,
    guard: Arc<fs::File>,
}

/// Non-secret durable reconciliation fence for one interrupted SSH enrollment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnrollmentMarker {
    pub version: u32,
    pub host: acct_peer::HostBinding,
    pub host_scope: String,
    pub route: String,
    pub executable: Option<String>,
    pub agent_scope: Option<String>,
    pub device_id: Option<String>,
    pub generation: Option<String>,
    #[serde(default)]
    pub rotation_proof_id: Option<String>,
    pub phase: EnrollmentPhase,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EnrollmentPhase {
    Preparing,
    Inviting,
    Sent,
}
impl EnrollmentMarker {
    fn valid(&self) -> bool {
        let digest = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
        self.version == 1
            && digest(&self.host.host_id)
            && digest(&self.host.host_fingerprint)
            && digest(&self.host_scope)
            && digest(&self.route)
            && self.executable.as_deref().is_none_or(digest)
            && self.agent_scope.as_deref().is_none_or(digest)
            && self.device_id.as_deref().is_none_or(digest)
            && self.generation.as_deref().is_none_or(digest)
            && self.rotation_proof_id.as_deref().is_none_or(digest)
            && (self.rotation_proof_id.is_none() || self.phase == EnrollmentPhase::Sent)
            && match self.phase {
                EnrollmentPhase::Preparing => self.generation.is_none(),
                EnrollmentPhase::Inviting => {
                    self.executable.is_some()
                        && self.agent_scope.is_some()
                        && self.device_id.is_some()
                        && self.generation.is_none()
                }
                EnrollmentPhase::Sent => {
                    self.executable.is_some()
                        && self.agent_scope.is_some()
                        && self.device_id.is_some()
                        && self.generation.is_some()
                }
            }
    }
}
/// Held for the entire uncertain external write; releasing the lock never
/// clears the marker. Other GUI processes cannot start or clear concurrently.
pub(crate) struct EnrollmentReservation {
    guard: fs::File,
    root: PathBuf,
}

const AUTO_SAVE_MARKER_VERSION: u32 = 1;
const MAX_AUTO_SAVE_MARKER_BYTES: u64 = 256;

#[derive(Debug, Deserialize)]
struct AnnotationsFile {
    #[serde(default)]
    annotations: Vec<AnnotationEntry>,
}

#[derive(Debug, Deserialize)]
struct AnnotationEntry {
    #[serde(default)]
    model: String,
    #[serde(default)]
    multiplier: String,
    #[serde(default)]
    promo_until: Option<String>,
    #[serde(default)]
    note: Option<String>,
}

/// 首次启动时的节点清单：只有一个启用中的本机节点。
pub fn default_nodes() -> Vec<ManagedNode> {
    vec![ManagedNode::new(
        LOCAL_NODE_ID,
        LOCAL_NODE_NAME,
        NodeTarget::Local,
    )]
}

/// 校验并解析 `magpie-annotations.toml`；`model` 与 `multiplier` 为必需字段。
pub fn parse_magpie_annotations(text: &str) -> Result<Vec<MagpieAnnotation>, StoreError> {
    let file: AnnotationsFile = toml::from_str(text).map_err(|_| {
        StoreError::InvalidAnnotations("标注文件格式无效，请检查 TOML 语法与字段类型".into())
    })?;
    file.annotations
        .into_iter()
        .map(|entry| {
            let model = entry.model.trim();
            let multiplier = entry.multiplier.trim();
            if model.is_empty() || multiplier.is_empty() {
                return Err(StoreError::InvalidAnnotations(
                    "每条 [[annotations]] 都需要非空的 model 与 multiplier".into(),
                ));
            }
            Ok(MagpieAnnotation {
                model: redact_text(model, &[]),
                multiplier: redact_text(multiplier, &[]),
                promo_until: entry
                    .promo_until
                    .as_deref()
                    .map(|value| redact_text(value.trim(), &[])),
                note: entry
                    .note
                    .as_deref()
                    .map(|value| redact_text(value.trim(), &[])),
                source: MagpieAnnotationSource::Annotated,
            })
        })
        .collect()
}

/// 桌面端数据目录（`%LOCALAPPDATA%\AccountSwitcher\desktop`）。
#[derive(Debug, Clone)]
pub struct DesktopStore {
    root: PathBuf,
    trusted_base: PathBuf,
}

impl DesktopStore {
    /// 按本机约定定位数据目录；测试用 [`DesktopStore::with_root`]。
    pub fn new() -> Result<Self, StoreError> {
        let base = env::var_os("LOCALAPPDATA")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .ok_or(StoreError::MissingDataDir)?;
        Ok(Self::from_local_app_data(base))
    }

    fn from_local_app_data(base: PathBuf) -> Self {
        Self {
            root: base.join("AccountSwitcher").join("desktop"),
            trusted_base: base,
        }
    }

    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        Self {
            trusted_base: root.clone(),
            root,
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn nodes_path(&self) -> PathBuf {
        self.root.join("nodes.json")
    }

    fn preferences_path(&self) -> PathBuf {
        self.root.join("preferences.json")
    }

    fn operations_path(&self) -> PathBuf {
        self.root.join("operations.jsonl")
    }

    fn quota_history_path(&self) -> PathBuf {
        self.root.join("quota-history-v2.json")
    }

    fn auto_save_marker_path(&self, provider: AccountProvider) -> PathBuf {
        self.root.join(match provider {
            AccountProvider::Codex => "auto-save-codex-pending.json",
            AccountProvider::Agy => "auto-save-agy-pending.json",
        })
    }

    /// Read an atomic marker without creating the store, lock, or marker.
    /// This is advisory: every actual automatic dispatch must first call
    /// begin_auto_save, which checks and arms the marker under desktop.lock.
    pub fn auto_save_pending(&self, provider: AccountProvider) -> Result<bool, StoreError> {
        let path = self.auto_save_marker_path(provider);
        let bytes = match self.read_checked_at_most(&path, MAX_AUTO_SAVE_MARKER_BYTES) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                return Err(StoreError::AutoSaveMarkerInvalid);
            }
            Err(source) => {
                return Err(StoreError::Read {
                    path: display(&path),
                    source,
                });
            }
        };
        // Parsing errors can quote untrusted input. Never retain or expose
        // those errors: a corrupt marker is a blocked state, not a log source.
        let marker: AutoSaveMarker =
            serde_json::from_slice(&bytes).map_err(|_| StoreError::AutoSaveMarkerInvalid)?;
        if marker.version != AUTO_SAVE_MARKER_VERSION || marker.provider != provider {
            return Err(StoreError::AutoSaveMarkerInvalid);
        }
        Ok(marker.pending)
    }

    fn write_auto_save_marker(
        &self,
        provider: AccountProvider,
        pending: bool,
    ) -> Result<(), StoreError> {
        self.write_json(
            &self.auto_save_marker_path(provider),
            &AutoSaveMarker {
                version: AUTO_SAVE_MARKER_VERSION,
                provider,
                pending,
            },
        )
    }

    fn auto_save_lock_path(&self, provider: AccountProvider) -> PathBuf {
        self.root.join(match provider {
            AccountProvider::Codex => "auto-save-codex.inflight.lock",
            AccountProvider::Agy => "auto-save-agy.inflight.lock",
        })
    }

    fn reserve_auto_save(
        &self,
        provider: AccountProvider,
    ) -> Result<AutoSaveReservation, StoreError> {
        let path = self.auto_save_lock_path(provider);
        let write_error = |source| StoreError::Write {
            path: display(&path),
            source,
        };
        let guard = self.open_lock_file(&path, true).map_err(write_error)?;
        // Unlike the short preferences lock, this lock is held across the
        // operation. A competing instance or explicit clear must not wait
        // five seconds (or infer that absence of a local job means idle).
        match guard.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => return Err(StoreError::AutoSaveInFlight),
            Err(error) => return Err(write_error(error.into())),
        }
        let reservation = AutoSaveReservation {
            provider,
            root: self.root.canonicalize().map_err(write_error)?,
            guard: Arc::new(guard),
        };
        self.require_auto_save_reservation(&reservation)?;
        Ok(reservation)
    }

    fn require_auto_save_reservation(
        &self,
        reservation: &AutoSaveReservation,
    ) -> Result<(), StoreError> {
        let path = self.auto_save_lock_path(reservation.provider);
        let read_error = |source| StoreError::Read {
            path: display(&path),
            source,
        };
        if self.root.canonicalize().map_err(read_error)? != reservation.root {
            return Err(StoreError::AutoSaveReservationMismatch);
        }
        // A canonical spelling alone is not proof of the original file after
        // directory replacement. Reopen the currently named lock without
        // creating it and compare physical file identity to the held handle.
        let current = self.open_lock_file(&path, false).map_err(read_error)?;
        if !same_lock_file(&reservation.guard, &current).map_err(read_error)? {
            return Err(StoreError::AutoSaveReservationMismatch);
        }
        Ok(())
    }

    /// Durably reserve this provider before dispatch. A competing process
    /// cannot begin or clear while any reservation clone is held; a restart
    /// after a lost reply still sees the durable pending marker.
    pub fn begin_auto_save(
        &self,
        provider: AccountProvider,
    ) -> Result<AutoSaveReservation, StoreError> {
        let reservation = self.reserve_auto_save(provider)?;
        let _guard = self.lock()?;
        self.require_auto_save_reservation(&reservation)?;
        if self.auto_save_pending(provider)? {
            return Err(StoreError::AutoSavePending);
        }
        self.write_auto_save_marker(provider, true)?;
        Ok(reservation)
    }

    /// Accept a confirmed operation result only with its own exact physical
    /// reservation. No account or operation identity is written to disk.
    pub fn finish_auto_save(&self, reservation: AutoSaveReservation) -> Result<(), StoreError> {
        self.require_auto_save_reservation(&reservation)?;
        let _guard = self.lock()?;
        self.require_auto_save_reservation(&reservation)?;
        self.clear_known_auto_save_marker(reservation.provider)
    }

    /// Explicit reconciliation, not completion of an operation. Acquiring
    /// the same nonblocking OS lock proves that no other managed instance
    /// can still own this in-flight reservation. Unknown marker evidence is
    /// never removed, overwritten, or interpreted as clear.
    pub fn clear_auto_save_pending(&self, provider: AccountProvider) -> Result<(), StoreError> {
        let reservation = self.reserve_auto_save(provider)?;
        self.finish_auto_save(reservation)
    }

    fn clear_known_auto_save_marker(&self, provider: AccountProvider) -> Result<(), StoreError> {
        if self.auto_save_pending(provider)? {
            self.write_auto_save_marker(provider, false)?;
        }
        Ok(())
    }

    fn enrollment_path(&self) -> PathBuf {
        self.root.join("ssh-enrollment-pending-v1.json")
    }
    fn enrollment_lock_path(&self) -> PathBuf {
        self.root.join("ssh-enrollment.inflight.lock")
    }
    pub(crate) fn reserve_enrollment(&self) -> Result<EnrollmentReservation, StoreError> {
        let path = self.enrollment_lock_path();
        let guard = self
            .open_lock_file(&path, true)
            .map_err(|source| StoreError::Write {
                path: display(&path),
                source,
            })?;
        match guard.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => return Err(StoreError::EnrollmentInFlight),
            Err(error) => {
                return Err(StoreError::Write {
                    path: display(&path),
                    source: error.into(),
                })
            }
        }
        let root = self
            .root
            .canonicalize()
            .map_err(|_| StoreError::EnrollmentMarkerInvalid)?;
        let reservation = EnrollmentReservation { guard, root };
        self.require_enrollment(&reservation)?;
        Ok(reservation)
    }
    fn require_enrollment(&self, reservation: &EnrollmentReservation) -> Result<(), StoreError> {
        let path = self.enrollment_lock_path();
        if self
            .root
            .canonicalize()
            .map_err(|_| StoreError::EnrollmentMarkerInvalid)?
            != reservation.root
        {
            return Err(StoreError::EnrollmentMarkerInvalid);
        }
        let current = self
            .open_lock_file(&path, false)
            .map_err(|_| StoreError::EnrollmentMarkerInvalid)?;
        if !same_lock_file(&reservation.guard, &current)
            .map_err(|_| StoreError::EnrollmentMarkerInvalid)?
        {
            return Err(StoreError::EnrollmentMarkerInvalid);
        }
        Ok(())
    }
    pub(crate) fn enrollment_pending(&self) -> Result<Option<EnrollmentMarker>, StoreError> {
        let path = self.enrollment_path();
        let bytes = match self.read_checked_at_most(&path, 8192) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(StoreError::EnrollmentMarkerInvalid),
        };
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct State {
            version: u32,
            pending: Option<EnrollmentMarker>,
        }
        let state: State =
            serde_json::from_slice(&bytes).map_err(|_| StoreError::EnrollmentMarkerInvalid)?;
        if state.version != 1 || state.pending.as_ref().is_some_and(|m| !m.valid()) {
            return Err(StoreError::EnrollmentMarkerInvalid);
        }
        Ok(state.pending)
    }
    /// Exact compare-and-write under the original OS lock; unknown evidence
    /// is not cleared and no stale client can replace a different operation.
    pub(crate) fn set_enrollment_pending(
        &self,
        reservation: &EnrollmentReservation,
        expected: Option<&EnrollmentMarker>,
        next: Option<&EnrollmentMarker>,
    ) -> Result<(), StoreError> {
        self.require_enrollment(reservation)?;
        let _guard = self.lock()?;
        self.require_enrollment(reservation)?;
        if self.enrollment_pending()?.as_ref() != expected || next.is_some_and(|m| !m.valid()) {
            return Err(StoreError::EnrollmentMarkerInvalid);
        }
        self.write_json(
            &self.enrollment_path(),
            &serde_json::json!({"version":1,"pending":next}),
        )
    }

    /// Read the native model's versioned, sanitized quota history. The model owns the schema.
    pub fn quota_history_bytes(&self) -> Result<Option<Vec<u8>>, StoreError> {
        let _guard = self.lock()?;
        let path = self.quota_history_path();
        match self.read_checked_at_most(&path, MAX_QUOTA_HISTORY_BYTES) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(StoreError::Read {
                path: display(&path),
                source,
            }),
        }
    }

    /// Atomically replace the quota history under the same lock as desktop preferences.
    /// Callers must serialize only sanitized quota observations, not raw provider replies.
    pub fn save_quota_history_bytes(&self, bytes: &[u8]) -> Result<(), StoreError> {
        let path = self.quota_history_path();
        check_size_with_limit(bytes.len() as u64, MAX_QUOTA_HISTORY_BYTES).map_err(|source| {
            StoreError::Write {
                path: display(&path),
                source,
            }
        })?;
        let _guard = self.lock()?;
        self.write_atomic(&path, bytes)
    }

    /// 默认标注文件位置：`%LOCALAPPDATA%\AccountSwitcher\magpie-annotations.toml`。
    fn default_magpie_annotations_path(&self) -> PathBuf {
        self.root
            .parent()
            .unwrap_or(&self.root)
            .join("magpie-annotations.toml")
    }

    /// 偏好覆盖路径优先，否则用默认位置。
    pub fn magpie_annotations_path(&self, preferences: &DesktopPreferences) -> PathBuf {
        preferences
            .magpie_annotations_override()
            .unwrap_or_else(|| self.default_magpie_annotations_path())
    }

    /// 读取节点清单；首次运行时写入并返回默认本机节点。
    pub fn nodes(&self) -> Result<Vec<ManagedNode>, StoreError> {
        let _guard = self.lock()?;
        self.load_nodes()
    }

    fn load_nodes(&self) -> Result<Vec<ManagedNode>, StoreError> {
        let path = self.nodes_path();
        if let Some(file) = self.read_json::<NodesFile>(&path)? {
            return Ok(file.nodes);
        }
        let nodes = default_nodes();
        self.write_nodes(&nodes)?;
        Ok(nodes)
    }

    pub fn save_nodes(&self, nodes: &[ManagedNode]) -> Result<(), StoreError> {
        let _guard = self.lock()?;
        self.write_nodes(nodes)
    }

    pub(crate) fn edit_nodes(
        &self,
        edit: impl FnOnce(&mut Vec<ManagedNode>) -> Result<(), String>,
    ) -> Result<Vec<ManagedNode>, StoreError> {
        let _guard = self.lock()?;
        let mut nodes = self.load_nodes()?;
        edit(&mut nodes).map_err(StoreError::InvalidNode)?;
        self.write_nodes(&nodes)?;
        Ok(nodes)
    }

    fn write_nodes(&self, nodes: &[ManagedNode]) -> Result<(), StoreError> {
        self.write_json(
            &self.nodes_path(),
            &NodesFile {
                nodes: nodes.to_vec(),
            },
        )
    }

    /// 读取偏好；首次运行时写入默认值，旧文件里的重复邮箱键在内存中归一（不在读路径写回）。
    pub fn preferences(&self) -> Result<DesktopPreferences, StoreError> {
        let _guard = self.lock()?;
        let path = self.preferences_path();
        if let Some(preferences) = self.read_json::<DesktopPreferences>(&path)? {
            return Ok(preferences.normalized());
        }
        let preferences = DesktopPreferences::default();
        self.write_json(&path, &preferences)?;
        Ok(preferences)
    }

    pub fn save_preferences(
        &self,
        preferences: &DesktopPreferences,
    ) -> Result<DesktopPreferences, StoreError> {
        let _guard = self.lock()?;
        let preferences = preferences.clone().normalized();
        self.write_json(&self.preferences_path(), &preferences)?;
        Ok(preferences)
    }

    /// 读取操作时间线，最新的在前；损坏的行直接跳过而不是整体失败。
    pub fn operations(&self) -> Result<Vec<OperationRecord>, StoreError> {
        let path = self.operations_path();
        let bytes = match self.read_checked(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => {
                return Err(StoreError::Read {
                    path: display(&path),
                    source,
                })
            }
        };
        let records: Vec<_> = bytes
            .rsplit(|byte| *byte == b'\n')
            .filter_map(|line| serde_json::from_slice::<OperationRecord>(line).ok())
            .take(OPERATIONS_LIMIT)
            .map(|record| record.sanitized())
            .collect();
        Ok(records)
    }

    /// 同一把文件锁保护多个桌面实例的整个读改写过程，损坏的行不占用历史条数。
    pub fn append_operation(&self, record: &OperationRecord) -> Result<(), StoreError> {
        let _guard = self.lock()?;
        let path = self.operations_path();
        let mut records = self.operations()?;
        records.truncate(OPERATIONS_LIMIT - 1);
        records.reverse();
        records.push(record.sanitized());
        let mut bytes = Vec::new();
        for record in &records {
            serde_json::to_writer(&mut bytes, record).map_err(|source| StoreError::Json {
                path: display(&path),
                source,
            })?;
            bytes.push(b'\n');
        }
        self.write_atomic(&path, &bytes)
    }

    fn open_lock_file(&self, path: &Path, create: bool) -> io::Result<fs::File> {
        if create {
            self.prepare_parent(path)?;
        } else {
            self.check_path(path)?;
        }
        let mut options = fs::OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create(create)
            .truncate(false);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // FILE_SHARE_READ | FILE_SHARE_WRITE. Prevent replacing a held lock.
            // FILE_FLAG_OPEN_REPARSE_POINT prevents following a substituted link.
            options.share_mode(3).custom_flags(0x0020_0000);
        }
        let file = options.open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || acct_path_guard::is_indirect(&meta) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "拒绝非常规锁文件",
            ));
        }
        self.check_path(path)?;
        Ok(file)
    }

    fn lock(&self) -> Result<fs::File, StoreError> {
        let path = self.root.join("desktop.lock");
        let acquire = || -> io::Result<fs::File> {
            let file = self.open_lock_file(&path, true)?;
            let start = Instant::now();
            loop {
                match file.try_lock() {
                    Ok(()) => return Ok(file),
                    Err(fs::TryLockError::WouldBlock)
                        if start.elapsed() < Duration::from_secs(5) =>
                    {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        };
        acquire().map_err(|source| StoreError::Write {
            path: display(&path),
            source,
        })
    }

    /// 读取标注文件；缺失与格式错误都通过 `MagpieAnnotationsState` 表达，不抛错。
    pub fn read_magpie_annotations(
        &self,
        preferences: &DesktopPreferences,
    ) -> MagpieAnnotationsState {
        let path = self.magpie_annotations_path(preferences);
        let text = match self.read_checked(&path).and_then(|bytes| {
            String::from_utf8(bytes)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "标注文件不是 UTF-8"))
        }) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return MagpieAnnotationsState {
                    path: display(&path),
                    exists: false,
                    text: String::new(),
                    annotations: Vec::new(),
                    error: None,
                }
            }
            Err(error) => {
                return MagpieAnnotationsState {
                    path: display(&path),
                    exists: true,
                    text: String::new(),
                    annotations: Vec::new(),
                    error: Some(redact_text(&format!("无法读取标注文件：{error}"), &[])),
                }
            }
        };
        let safe_text = redact_text(&text, &[]);
        if safe_text != text {
            return MagpieAnnotationsState {
                path: display(&path),
                exists: true,
                text: safe_text,
                annotations: Vec::new(),
                error: Some("标注文件含敏感内容，已隐藏，请在本地文件中清理".into()),
            };
        }
        match parse_magpie_annotations(&text) {
            Ok(annotations) => MagpieAnnotationsState {
                path: display(&path),
                exists: true,
                text,
                annotations,
                error: None,
            },
            Err(error) => MagpieAnnotationsState {
                path: display(&path),
                exists: true,
                text,
                annotations: Vec::new(),
                error: Some(error.to_string()),
            },
        }
    }

    /// 校验通过才落盘；非法 TOML 或缺失必需字段不会覆盖现有文件。
    pub fn save_magpie_annotations(
        &self,
        preferences: &DesktopPreferences,
        text: &str,
    ) -> Result<MagpieAnnotationsState, StoreError> {
        if redact_text(text, &[]) != text {
            return Err(StoreError::InvalidAnnotations(
                "标注不应包含凭据或敏感链接".into(),
            ));
        }
        let annotations = parse_magpie_annotations(text)?;
        let _guard = self.lock()?;
        let path = self.magpie_annotations_path(preferences);
        self.write_atomic(&path, text.as_bytes())?;
        Ok(MagpieAnnotationsState {
            path: display(&path),
            exists: true,
            text: text.to_owned(),
            annotations,
            error: None,
        })
    }

    fn read_json<T: DeserializeOwned>(&self, path: &Path) -> Result<Option<T>, StoreError> {
        match self.read_checked(path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes)
                    .map(Some)
                    .map_err(|source| StoreError::Json {
                        path: display(path),
                        source,
                    })
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(StoreError::Read {
                path: display(path),
                source,
            }),
        }
    }

    fn write_json<T: Serialize>(&self, path: &Path, value: &T) -> Result<(), StoreError> {
        let mut text = serde_json::to_string_pretty(value).map_err(|source| StoreError::Json {
            path: display(path),
            source,
        })?;
        text.push('\n');
        self.write_atomic(path, text.as_bytes())
    }
}

#[cfg(unix)]
fn same_lock_file(held: &fs::File, current: &fs::File) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let held = held.metadata()?;
    let current = current.metadata()?;
    Ok(held.nlink() == 1
        && current.nlink() == 1
        && (held.dev(), held.ino()) == (current.dev(), current.ino()))
}

#[cfg(windows)]
fn same_lock_file(held: &fs::File, current: &fs::File) -> io::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FileIdInfo, FileStandardInfo, GetFileInformationByHandleEx, FILE_ID_INFO,
        FILE_STANDARD_INFO,
    };
    // FileSystem bindings are already enabled by the existing acct-path-guard
    // dependency. Check actual handle identity, not filename, timestamps, or
    // an environment username.
    fn id(file: &fs::File) -> io::Result<(u64, [u8; 16])> {
        let mut id = FILE_ID_INFO::default();
        let mut standard = FILE_STANDARD_INFO::default();
        // SAFETY: class matches each writable structure; file handle lives
        // through both calls and no pointers escape.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileIdInfo,
                (&mut id as *mut FILE_ID_INFO).cast(),
                std::mem::size_of::<FILE_ID_INFO>() as u32,
            ) != 0
                && GetFileInformationByHandleEx(
                    file.as_raw_handle(),
                    FileStandardInfo,
                    (&mut standard as *mut FILE_STANDARD_INFO).cast(),
                    std::mem::size_of::<FILE_STANDARD_INFO>() as u32,
                ) != 0
        };
        if !ok {
            return Err(io::Error::last_os_error());
        }
        if standard.DeletePending
            || standard.Directory
            || standard.NumberOfLinks != 1
            || id.FileId.Identifier == [0; 16]
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "拒绝无法核对的锁文件",
            ));
        }
        Ok((id.VolumeSerialNumber, id.FileId.Identifier))
    }
    Ok(id(held)? == id(current)?)
}

const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_QUOTA_HISTORY_BYTES: u64 = 1024 * 1024;

fn check_size(size: u64) -> io::Result<()> {
    check_size_with_limit(size, MAX_FILE_BYTES)
}

fn check_size_with_limit(size: u64, limit: u64) -> io::Result<()> {
    if size > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("文件超过 {} MiB", limit / (1024 * 1024)),
        ));
    }
    Ok(())
}

impl DesktopStore {
    fn check_path(&self, path: &Path) -> io::Result<()> {
        use acct_path_guard::{checked_metadata, is_config};
        // with_root also owns the default annotations file next to the desktop directory.
        let base =
            if self.root == self.trusted_base && path == self.default_magpie_annotations_path() {
                self.root.parent()
            } else {
                Some(self.trusted_base.as_path())
            };
        let meta = checked_metadata(path, base)?;
        if meta.as_ref().is_some_and(|meta| !meta.is_file()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "拒绝非常规文件",
            ));
        }
        // The resolved name also covers existing Windows short-name aliases.
        if is_config(path) || (meta.is_some() && is_config(&path.canonicalize()?)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "拒绝访问 config.toml",
            ));
        }
        Ok(())
    }

    fn read_checked(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.read_checked_at_most(path, MAX_FILE_BYTES)
    }

    fn read_checked_at_most(&self, path: &Path, limit: u64) -> io::Result<Vec<u8>> {
        self.check_path(path)?;
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // Do not follow a reparse point substituted for the final path component.
            options.custom_flags(0x0020_0000);
        }
        let file = options.open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || acct_path_guard::is_indirect(&metadata) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "拒绝非常规文件",
            ));
        }
        self.check_path(path)?;
        check_size_with_limit(metadata.len(), limit)?;
        let mut bytes = Vec::new();
        file.take(limit + 1).read_to_end(&mut bytes)?;
        check_size_with_limit(bytes.len() as u64, limit)?;
        Ok(bytes)
    }

    fn prepare_parent(&self, path: &Path) -> io::Result<PathBuf> {
        self.check_path(path)?;
        let absolute = std::path::absolute(path)?;
        let parent = absolute
            .parent()
            .ok_or_else(|| io::Error::other("缺少父目录"))?;
        fs::create_dir_all(parent)?;
        self.check_path(path)?;
        Ok(parent.to_owned())
    }

    fn write_atomic(&self, path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
        let persist = || -> io::Result<()> {
            check_size(bytes.len() as u64)?;
            let parent = self.prepare_parent(path)?;
            let mut temp = tempfile::NamedTempFile::new_in(&parent)?;
            #[cfg(windows)]
            {
                use acct_path_guard::{
                    retry_atomic_replace, AtomicTempCleanup, RETAINED_TEMP_HINT,
                };
                // Failed guard evidence may mean the temporary name now points
                // elsewhere. Cleanup is by the original file handle only.
                temp.disable_cleanup(true);
                let retained = |error: io::Error| {
                    io::Error::new(error.kind(), format!("{error}. {RETAINED_TEMP_HINT}"))
                };
                temp.as_file_mut().write_all(bytes).map_err(retained)?;
                temp.as_file().sync_all().map_err(retained)?;
                let absolute = std::path::absolute(path).map_err(retained)?;
                let temp_path = temp.path().to_owned();
                let check = || self.check_path(path);
                let proof = AtomicTempCleanup::capture(&absolute, &temp_path, temp.as_file());
                let mut temp = Some(temp);
                if let Err(failure) = retry_atomic_replace(&absolute, &temp_path, check, || {
                    match temp
                        .take()
                        .expect("retained synced tempfile")
                        .persist(&absolute)
                    {
                        Ok(_) => Ok(()),
                        Err(err) => {
                            temp = Some(err.file);
                            Err(err.error)
                        }
                    }
                }) {
                    let cleaned = failure.cleanup_allowed
                        && proof.zip(temp.as_ref()).is_some_and(|(proof, original)| {
                            proof.cleanup(&absolute, &temp_path, original.as_file(), || {
                                check().is_ok()
                            })
                        });
                    return Err(if cleaned {
                        failure.error
                    } else {
                        retained(failure.error)
                    });
                }
            }
            #[cfg(not(windows))]
            {
                temp.write_all(bytes)?;
                temp.as_file().sync_all()?;
                self.check_path(path)?;
                temp.persist(path).map_err(|error| error.error)?;
            }
            #[cfg(unix)]
            fs::File::open(parent)?.sync_all()?;
            Ok(())
        };
        persist().map_err(|source| StoreError::Write {
            path: display(path),
            source,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 与生产布局一致：`<temp>\AccountSwitcher\desktop`，标注文件落在 `<temp>\AccountSwitcher`。
    fn store() -> (tempfile::TempDir, DesktopStore) {
        let temp = tempfile::tempdir().unwrap();
        let store = DesktopStore::with_root(temp.path().join("AccountSwitcher").join("desktop"));
        (temp, store)
    }

    #[cfg(windows)]
    #[test]
    fn synced_desktop_writer_retries_transient_occupancy_without_leaking_or_losing_old_file() {
        use std::{os::windows::fs::OpenOptionsExt, thread, time::Duration};
        let (_temp, store) = store();
        let path = store.root.join("synthetic-replace.json");
        store.write_atomic(&path, b"old fixture").unwrap();
        let hold = || {
            fs::OpenOptions::new()
                .read(true)
                .share_mode(3)
                .open(&path)
                .unwrap()
        };
        let locked = hold();
        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(70));
            drop(locked);
        });
        store.write_atomic(&path, b"updated fixture").unwrap();
        release.join().unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"updated fixture");

        let held = hold();
        let error = store.write_atomic(&path, b"must not replace").unwrap_err();
        assert!(error
            .to_string()
            .contains("Atomic replacement remained blocked"));
        assert_eq!(fs::read(&path).unwrap(), b"updated fixture");
        drop(held);
        assert_eq!(fs::read_dir(&store.root).unwrap().count(), 1);
    }

    #[test]
    fn seeds_the_local_node_and_preferences_on_first_read() {
        let (_temp, store) = store();
        let nodes = store.nodes().unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].id, LOCAL_NODE_ID);
        assert_eq!(nodes[0].name, "本机 Windows");
        assert_eq!(nodes[0].target, NodeTarget::Local);
        assert!(nodes[0].enabled);
        assert!(store.root().join("nodes.json").is_file());

        let preferences = store.preferences().unwrap();
        assert_eq!(preferences, DesktopPreferences::default());
        assert_eq!(preferences.quota_timeout_secs(), 120);
        assert!(!preferences.offline_codex_fallback, "离线回退默认关闭");
        assert!(store.root().join("preferences.json").is_file());
    }

    #[test]
    fn auto_save_marker_is_independent_durable_and_read_only_on_absence() {
        let (_temp, store) = store();
        let codex = AccountProvider::Codex;
        let agy = AccountProvider::Agy;
        assert!(!store.auto_save_pending(codex).unwrap());
        assert!(!store.auto_save_pending(agy).unwrap());
        assert!(!store.root().exists());

        let codex_inflight = store.begin_auto_save(codex).unwrap();
        let codex_path = store.auto_save_marker_path(codex);
        let agy_path = store.auto_save_marker_path(agy);
        assert!(!agy_path.exists());
        let before = fs::read(&codex_path).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&before).unwrap(),
            serde_json::json!({"version": 1, "provider": "codex", "pending": true}),
        );

        // A new store instance represents a restart with no in-memory latch.
        let restarted = DesktopStore::with_root(store.root().to_owned());
        assert!(restarted.auto_save_pending(codex).unwrap());
        assert!(!restarted.auto_save_pending(agy).unwrap());
        assert!(matches!(
            restarted.begin_auto_save(codex),
            Err(StoreError::AutoSaveInFlight)
        ));
        assert!(matches!(
            restarted.clear_auto_save_pending(codex),
            Err(StoreError::AutoSaveInFlight)
        ));
        assert_eq!(fs::read(&codex_path).unwrap(), before);

        let agy_inflight = restarted.begin_auto_save(agy).unwrap();
        let agy_before = fs::read(&agy_path).unwrap();
        let worker_copy = codex_inflight.clone();
        restarted.finish_auto_save(codex_inflight).unwrap();
        // Even if a confirmed result was recorded, any outstanding worker
        // clone still owns the OS lock. No competing dispatch can start.
        assert!(matches!(
            restarted.begin_auto_save(codex),
            Err(StoreError::AutoSaveInFlight)
        ));
        drop(worker_copy);
        let reopened = DesktopStore::with_root(store.root().to_owned());
        assert!(!reopened.auto_save_pending(codex).unwrap());
        assert!(reopened.auto_save_pending(agy).unwrap());
        assert_eq!(fs::read(&agy_path).unwrap(), agy_before);
        let cleared = fs::read(&codex_path).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&cleared).unwrap(),
            serde_json::json!({"version": 1, "provider": "codex", "pending": false}),
        );
        reopened.clear_auto_save_pending(codex).unwrap();
        assert_eq!(fs::read(&codex_path).unwrap(), cleared);
        let uncertain = reopened.begin_auto_save(codex).unwrap();
        assert!(store.auto_save_pending(codex).unwrap());
        drop(uncertain); // lost reply, OS lock released but durable bit kept
        let after_restart = DesktopStore::with_root(store.root().to_owned());
        assert!(after_restart.auto_save_pending(codex).unwrap());
        assert!(matches!(
            after_restart.begin_auto_save(codex),
            Err(StoreError::AutoSavePending)
        ));
        after_restart.clear_auto_save_pending(codex).unwrap();
        assert!(!after_restart.auto_save_pending(codex).unwrap());
        reopened.finish_auto_save(agy_inflight).unwrap();
        assert!(!store.auto_save_pending(agy).unwrap());
    }

    #[test]
    fn concurrent_auto_save_begin_allows_only_one_desktop_instance() {
        let (_temp, store) = store();
        let root = store.root().to_owned();
        let barrier = std::sync::Barrier::new(2);
        let begin = || {
            let contender = DesktopStore::with_root(root.clone());
            barrier.wait();
            contender.begin_auto_save(AccountProvider::Codex)
        };
        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(begin);
            let second = scope.spawn(begin);
            (first.join().unwrap(), second.join().unwrap())
        });
        assert!(matches!(
            (first, second),
            (Ok(_), Err(StoreError::AutoSaveInFlight)) | (Err(StoreError::AutoSaveInFlight), Ok(_))
        ));
        assert!(store.auto_save_pending(AccountProvider::Codex).unwrap());
        assert!(!store.auto_save_pending(AccountProvider::Agy).unwrap());
        assert!(!store.auto_save_marker_path(AccountProvider::Agy).exists());
    }

    const AUTO_SAVE_PROBE_ROOT: &str = "LOGIN_FERRY_SYNTHETIC_AUTO_SAVE_PROBE_ROOT";
    const AUTO_SAVE_PROBE_MODE: &str = "LOGIN_FERRY_SYNTHETIC_AUTO_SAVE_PROBE_MODE";
    const AUTO_SAVE_TEST_SENTINEL: &[u8] = b"synthetic autosave reservation fixture only";

    #[test]
    fn auto_save_reservation_child_probe() {
        let Some(root) = env::var_os(AUTO_SAVE_PROBE_ROOT) else {
            return;
        };
        let root = PathBuf::from(root).canonicalize().unwrap();
        // This process entry is for a parent-created temporary fixture only.
        assert!(root.starts_with(env::temp_dir().canonicalize().unwrap()));
        assert_eq!(
            fs::read(root.join("synthetic-auto-save-test-only")).unwrap(),
            AUTO_SAVE_TEST_SENTINEL
        );
        let store = DesktopStore::with_root(root);
        let codex = AccountProvider::Codex;
        match env::var(AUTO_SAVE_PROBE_MODE).as_deref() {
            Ok("held") => {
                assert!(matches!(
                    store.begin_auto_save(codex),
                    Err(StoreError::AutoSaveInFlight)
                ));
                assert!(matches!(
                    store.clear_auto_save_pending(codex),
                    Err(StoreError::AutoSaveInFlight)
                ));
                // A differently scoped provider is not blocked by this lock.
                let agy = store.begin_auto_save(AccountProvider::Agy).unwrap();
                store.finish_auto_save(agy).unwrap();
            }
            Ok("released") => {
                assert!(store.auto_save_pending(codex).unwrap());
                assert!(matches!(
                    store.begin_auto_save(codex),
                    Err(StoreError::AutoSavePending)
                ));
                store.clear_auto_save_pending(codex).unwrap();
                assert!(!store.auto_save_pending(codex).unwrap());
            }
            _ => panic!("unexpected synthetic reservation probe mode"),
        }
    }

    #[test]
    fn auto_save_reservation_blocks_another_process_and_persists_after_drop() {
        let (_temp, store) = store();
        let reservation = store.begin_auto_save(AccountProvider::Codex).unwrap();
        fs::write(
            store.root().join("synthetic-auto-save-test-only"),
            AUTO_SAVE_TEST_SENTINEL,
        )
        .unwrap();
        let run = |mode| {
            let output = std::process::Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "store::tests::auto_save_reservation_child_probe",
                    "--test-threads=1",
                ])
                .env(AUTO_SAVE_PROBE_ROOT, store.root())
                .env(AUTO_SAVE_PROBE_MODE, mode)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "synthetic process probe failed: {} {}",
                stdout,
                String::from_utf8_lossy(&output.stderr)
            );
        };
        run("held");
        assert!(store.auto_save_pending(AccountProvider::Codex).unwrap());
        drop(reservation);
        run("released");
        assert!(!store.auto_save_pending(AccountProvider::Codex).unwrap());
    }

    #[test]
    fn auto_save_reservation_rejects_foreign_store_without_consuming_its_marker() {
        let (_temp, first) = store();
        let (_other_temp, other) = store();
        let provider = AccountProvider::Codex;
        let first_guard = first.begin_auto_save(provider).unwrap();
        let other_guard = other.begin_auto_save(provider).unwrap();
        assert!(matches!(
            other.finish_auto_save(first_guard.clone()),
            Err(StoreError::AutoSaveReservationMismatch)
        ));
        assert!(first.auto_save_pending(provider).unwrap());
        assert!(other.auto_save_pending(provider).unwrap());
        assert!(matches!(
            other.clear_auto_save_pending(provider),
            Err(StoreError::AutoSaveInFlight)
        ));
        other.finish_auto_save(other_guard).unwrap();
        // Equivalent spelling of the exact physical root is accepted.
        let same = DesktopStore::with_root(first.root().join("."));
        same.finish_auto_save(first_guard).unwrap();
        assert!(!first.auto_save_pending(provider).unwrap());
        assert!(!other.auto_save_pending(provider).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn auto_save_reservation_does_not_clear_recreated_store_at_same_spelling() {
        let (_temp, original) = store();
        let provider = AccountProvider::Codex;
        let previous = original.begin_auto_save(provider).unwrap();
        let moved = original.root().with_file_name("moved-desktop");
        fs::rename(original.root(), &moved).unwrap();
        let replacement = DesktopStore::with_root(original.root().to_owned());
        let current = replacement.begin_auto_save(provider).unwrap();
        assert!(matches!(
            replacement.finish_auto_save(previous),
            Err(StoreError::AutoSaveReservationMismatch)
        ));
        assert!(replacement.auto_save_pending(provider).unwrap());
        assert!(DesktopStore::with_root(moved)
            .auto_save_pending(provider)
            .unwrap());
        replacement.finish_auto_save(current).unwrap();
        assert!(!replacement.auto_save_pending(provider).unwrap());
    }

    #[test]
    fn invalid_auto_save_marker_fails_closed_and_never_echoes_or_overwrites_payload() {
        let (_temp, store) = store();
        let codex = AccountProvider::Codex;
        let agy = AccountProvider::Agy;
        fs::create_dir_all(store.root()).unwrap();
        let path = store.auto_save_marker_path(codex);
        let oversized = vec![b'x'; MAX_AUTO_SAVE_MARKER_BYTES as usize + 1];
        let invalid: &[&[u8]] = &[
            b"not json synthetic-private-marker",
            br#"{"version":1,"provider":"synthetic-private-marker","pending":false}"#,
            br#"{"version":1,"provider":"codex","pending":false,"synthetic-private-marker":true}"#,
            br#"{"version":2,"provider":"codex","pending":false}"#,
            br#"{"version":1,"provider":"agy","pending":false}"#,
            br#"{"version":1,"provider":"codex","pending":false,"pending":true}"#,
            br#"{"version":1,"provider":"codex"}"#,
            br#"{"version":1,"provider":"codex","pending":"false"}"#,
            &oversized,
        ];
        for bytes in invalid {
            fs::write(&path, bytes).unwrap();
            let errors = [
                store.auto_save_pending(codex).unwrap_err(),
                store.begin_auto_save(codex).unwrap_err(),
                store.clear_auto_save_pending(codex).unwrap_err(),
            ];
            for error in errors {
                assert!(matches!(error, StoreError::AutoSaveMarkerInvalid));
                assert!(!format!("{error:?} {error}").contains("synthetic-private-marker"));
            }
            assert_eq!(fs::read(&path).unwrap().as_slice(), *bytes);
            assert!(!store.auto_save_pending(agy).unwrap());
            assert!(!store.auto_save_marker_path(agy).exists());
        }
        // A damaged Codex marker does not prevent an independent AGY marker.
        store.begin_auto_save(agy).unwrap();
        assert!(store.auto_save_pending(agy).unwrap());
        assert_eq!(fs::read(&path).unwrap(), oversized);
    }

    #[test]
    fn auto_save_marker_rejects_nonregular_and_indirect_targets() {
        let (_temp, store) = store();
        let provider = AccountProvider::Codex;
        fs::create_dir_all(store.root()).unwrap();
        let path = store.auto_save_marker_path(provider);
        fs::create_dir(&path).unwrap();
        assert!(store.auto_save_pending(provider).is_err());
        assert!(store.begin_auto_save(provider).is_err());
        assert!(store.clear_auto_save_pending(provider).is_err());
        assert!(path.is_dir());
        fs::remove_dir(&path).unwrap();

        let target = store.root().join("synthetic-external-marker.json");
        let bytes = br#"{"version":1,"provider":"codex","pending":false}"#;
        fs::write(&target, bytes).unwrap();
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&target, &path);
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&target, &path);
        if linked.is_ok() {
            assert!(store.auto_save_pending(provider).is_err());
            assert!(store.begin_auto_save(provider).is_err());
            assert!(store.clear_auto_save_pending(provider).is_err());
            assert!(path.is_symlink());
        }
        assert_eq!(fs::read(&target).unwrap().as_slice(), bytes);
    }

    #[test]
    fn auto_save_nonregular_or_hardlinked_inflight_lock_never_arms_marker() {
        let (_temp, store) = store();
        let provider = AccountProvider::Codex;
        fs::create_dir_all(store.root()).unwrap();
        let lock_path = store.auto_save_lock_path(provider);
        fs::create_dir(&lock_path).unwrap();
        assert!(store.begin_auto_save(provider).is_err());
        assert!(store.clear_auto_save_pending(provider).is_err());
        assert!(!store.auto_save_marker_path(provider).exists());
        fs::remove_dir(&lock_path).unwrap();
        let other = store.root().join("synthetic-other-lock");
        fs::write(&other, b"preserved fixture").unwrap();
        fs::hard_link(&other, &lock_path).unwrap();
        assert!(store.begin_auto_save(provider).is_err());
        assert!(store.clear_auto_save_pending(provider).is_err());
        assert!(!store.auto_save_marker_path(provider).exists());
        assert_eq!(fs::read(&other).unwrap(), b"preserved fixture");
    }

    #[test]
    fn quota_history_is_optional_bounded_and_atomically_replaced() {
        let (_temp, store) = store();
        assert_eq!(store.quota_history_bytes().unwrap(), None);
        let original = br#"{"version":2,"observations":[]}"#;
        store.save_quota_history_bytes(original).unwrap();
        assert_eq!(
            store.quota_history_bytes().unwrap().as_deref(),
            Some(original.as_slice())
        );
        assert!(store.root().join("quota-history-v2.json").is_file());
        let oversized = vec![b'x'; MAX_QUOTA_HISTORY_BYTES as usize + 1];
        assert!(store.save_quota_history_bytes(&oversized).is_err());
        assert_eq!(
            store.quota_history_bytes().unwrap().as_deref(),
            Some(original.as_slice())
        );
        let replacement = br#"{"version":2,"observations":[1]}"#;
        store.save_quota_history_bytes(replacement).unwrap();
        assert_eq!(
            store.quota_history_bytes().unwrap().as_deref(),
            Some(replacement.as_slice())
        );
        fs::File::create(store.quota_history_path())
            .unwrap()
            .set_len(MAX_QUOTA_HISTORY_BYTES + 1)
            .unwrap();
        assert!(store.quota_history_bytes().is_err());
    }

    #[test]
    fn quota_history_rejects_an_indirect_final_target() {
        let (temp, store) = store();
        assert_eq!(store.quota_history_bytes().unwrap(), None);
        let outside = temp.path().join("outside.json");
        fs::write(&outside, b"preserved").unwrap();
        let link = store.quota_history_path();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&outside, &link);
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&outside, &link);
        if linked.is_ok() {
            assert!(store.quota_history_bytes().is_err());
            assert!(store.save_quota_history_bytes(b"changed").is_err());
            assert!(link.is_symlink());
        }
        assert_eq!(fs::read(&outside).unwrap(), b"preserved");
    }

    #[test]
    fn existing_preferences_keep_background_writes_disabled() {
        let (_temp, store) = store();
        let mut prefs: DesktopPreferences = serde_json::from_str("{}").unwrap();
        assert_eq!(prefs, DesktopPreferences::default());
        assert!(!prefs.auto_quota && !prefs.auto_save_logins && !prefs.close_to_tray);
        assert!(prefs.check_updates);
        prefs.auto_quota = true;
        prefs.close_to_tray = true;
        prefs.quota_interval_mins = 1;
        store.save_preferences(&prefs).unwrap();
        let saved = store.preferences().unwrap();
        assert_eq!(saved.quota_interval_mins, 5);
        assert!(saved.auto_quota && saved.close_to_tray);
    }

    #[test]
    fn round_trips_nodes_and_preferences() {
        let (_temp, store) = store();
        let mut node = ManagedNode::new(
            "wsl:Ubuntu",
            "Ubuntu",
            NodeTarget::Wsl {
                distribution: "Ubuntu".into(),
                user: Some("example".into()),
            },
        );
        node.os_hint = Some("linux".into());
        node.group = Some("开发".into());
        store.save_nodes(&[node.clone()]).unwrap();
        assert_eq!(store.nodes().unwrap(), vec![node]);

        let preferences = DesktopPreferences {
            local_acct_bin: Some("C:\\acct.exe ".into()),
            magpie_annotations_path: Some("C:\\annotations.toml ".into()),
            default_quota_timeout_secs: 0,
            offline_codex_fallback: false,
            chrome_profile_overrides: BTreeMap::from([(
                "work@example.com".to_owned(),
                "Profile 1".to_owned(),
            )]),
            release_repo: Some(" owner/repo ".into()),
            ..DesktopPreferences::default()
        };
        store.save_preferences(&preferences).unwrap();
        let loaded = store.preferences().unwrap();
        assert_eq!(loaded, preferences.clone().normalized());
        assert_eq!(
            loaded.local_acct_bin_path(),
            Some(PathBuf::from("C:\\acct.exe "))
        );
        assert_eq!(loaded.quota_timeout_secs(), 1, "超时至少 1 秒");
        assert_eq!(
            loaded.release_repo.as_deref(),
            Some("owner/repo"),
            "发布仓库落盘前去掉首尾空白"
        );
        assert_eq!(loaded.release_repo_override(), Some("owner/repo"));
        assert_eq!(
            store.magpie_annotations_path(&loaded),
            PathBuf::from("C:\\annotations.toml ")
        );
        let blank = DesktopPreferences {
            local_acct_bin: Some("   ".into()),
            magpie_annotations_path: Some(" \t ".into()),
            release_repo: Some(" \t ".into()),
            ..DesktopPreferences::default()
        }
        .normalized();
        assert_eq!(blank.local_acct_bin_path(), None);
        assert_eq!(blank.magpie_annotations_override(), None);
        assert_eq!(blank.release_repo, None, "纯空白仓库按未配置处理");
        assert_eq!(blank.release_repo_override(), None);
    }

    #[test]
    fn legacy_duplicate_chrome_overrides_are_cleaned_up_on_read() {
        let (_temp, store) = store();
        fs::create_dir_all(store.root()).unwrap();
        let legacy = DesktopPreferences {
            chrome_profile_overrides: BTreeMap::from([
                ("Work@Example.com".to_owned(), "Profile 1".to_owned()),
                ("work@example.com".to_owned(), "Profile 2".to_owned()),
            ]),
            ..DesktopPreferences::default()
        };
        fs::write(
            store.preferences_path(),
            serde_json::to_string_pretty(&legacy).unwrap(),
        )
        .unwrap();

        let loaded = store.preferences().unwrap();
        assert_eq!(
            loaded.chrome_profile_overrides,
            BTreeMap::from([("work@example.com".to_owned(), "Profile 2".to_owned())])
        );
        assert_eq!(
            loaded.chrome_profile_override("WORK@example.com"),
            Some("Profile 2")
        );
        // 读路径不做磁盘写回，保存偏好时才将归一结果落盘清理旧键。
        let saved = store.save_preferences(&loaded).unwrap();
        assert_eq!(
            saved.chrome_profile_overrides,
            loaded.chrome_profile_overrides
        );
        let raw = fs::read_to_string(store.preferences_path()).unwrap();
        assert!(!raw.contains("Work@Example.com"));
    }

    #[test]
    fn defaults_the_magpie_path_next_to_the_desktop_directory() {
        let temp = tempfile::tempdir().unwrap();
        let store = DesktopStore::with_root(temp.path().join("AccountSwitcher").join("desktop"));
        assert_eq!(
            store.magpie_annotations_path(&DesktopPreferences::default()),
            temp.path()
                .join("AccountSwitcher")
                .join("magpie-annotations.toml")
        );
    }

    #[test]
    fn reports_missing_and_invalid_annotation_files_without_failing() {
        let (_temp, store) = store();
        let preferences = DesktopPreferences::default();
        let missing = store.read_magpie_annotations(&preferences);
        assert!(!missing.exists);
        assert!(missing.text.is_empty());
        assert!(missing.annotations.is_empty());
        assert_eq!(missing.error, None);

        let path = store.magpie_annotations_path(&preferences);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "not toml = [").unwrap();
        let invalid = store.read_magpie_annotations(&preferences);
        assert!(invalid.exists);
        assert!(invalid.error.unwrap().contains("标注文件格式无效"));
    }

    #[test]
    fn validates_annotation_entries_and_refuses_to_overwrite_with_invalid_text() {
        let (_temp, store) = store();
        let preferences = DesktopPreferences::default();
        let path = store.magpie_annotations_path(&preferences);

        let valid = "[[annotations]]\nmodel = \"gemini-4-carbon\"\nmultiplier = \"0.5x\"\npromo_until = \"2026-12-31\"\nnote = \"活动期\"\n";
        let state = store.save_magpie_annotations(&preferences, valid).unwrap();
        assert_eq!(state.path, display(&path));
        assert!(state.exists);
        assert_eq!(state.annotations.len(), 1);
        assert_eq!(state.annotations[0].model, "gemini-4-carbon");
        assert_eq!(state.annotations[0].multiplier, "0.5x");
        assert_eq!(
            state.annotations[0].promo_until.as_deref(),
            Some("2026-12-31")
        );
        assert_eq!(
            state.annotations[0].source,
            MagpieAnnotationSource::Annotated
        );

        for invalid in [
            "[[annotations]]\nmodel = \"only-model\"\n",
            "[[annotations]]\nmodel = \" \"\nmultiplier = \"1x\"\n",
            "[[annotations]]\nmultiplier = \"1x\"\n",
            "annotations = 3\n",
        ] {
            let error = store
                .save_magpie_annotations(&preferences, invalid)
                .expect_err("invalid annotations must be rejected");
            assert!(
                matches!(error, StoreError::InvalidAnnotations(_)),
                "{error}"
            );
        }
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            valid,
            "非法输入不得覆盖已有文件"
        );

        let cleared = store.save_magpie_annotations(&preferences, "").unwrap();
        assert!(cleared.annotations.is_empty());
    }

    #[test]
    fn operations_are_redacted_appended_and_capped() {
        let (_temp, store) = store();
        let node = ManagedNode::new("local", "本机 Windows", NodeTarget::Local);
        let record = OperationRecord::new(
            "switch_codex",
            Some(&node),
            false,
            true,
            "切换 Codex 到 primary（access_token=fixture-secret）",
            Some("Authorization: Bearer fixture-token".into()),
        );
        store.append_operation(&record).unwrap();

        let operations = store.operations().unwrap();
        assert_eq!(operations.len(), 1);
        assert_eq!(operations[0].id, record.id);
        assert!(!operations[0].summary.contains("fixture-secret"));
        assert!(operations[0].summary.contains("[hidden]"));
        assert_eq!(
            operations[0].detail.as_deref(),
            Some("Authorization: Bearer [hidden]")
        );
        let raw = fs::read_to_string(store.operations_path()).unwrap();
        assert!(!raw.contains("fixture-secret"));
        assert!(!raw.contains("fixture-token"));
        assert_eq!(raw.lines().count(), 1);

        for index in 0..(OPERATIONS_LIMIT + 20) {
            let extra = OperationRecord::new(
                "warmup_codex",
                Some(&node),
                false,
                true,
                format!("预热第 {index} 次"),
                None,
            );
            store.append_operation(&extra).unwrap();
        }
        let operations = store.operations().unwrap();
        assert_eq!(operations.len(), OPERATIONS_LIMIT);
        assert_eq!(operations[0].summary, "预热第 219 次", "最新的排在最前");
        assert_eq!(operations[OPERATIONS_LIMIT - 1].summary, "预热第 20 次");
        assert_eq!(
            fs::read_to_string(store.operations_path())
                .unwrap()
                .lines()
                .count(),
            OPERATIONS_LIMIT
        );
    }

    #[test]
    fn concurrent_appends_keep_every_record_and_leave_no_temp_files() {
        let (_temp, store) = store();
        let root = store.root().to_path_buf();
        let node = ManagedNode::new("local", "本机 Windows", NodeTarget::Local);
        std::thread::scope(|scope| {
            for writer in 0..8 {
                let root = root.clone();
                let node = node.clone();
                scope.spawn(move || {
                    // 桌面壳每个命令都会新建一个 store，锁必须是进程级的。
                    let store = DesktopStore::with_root(root);
                    for step in 0..10 {
                        let record = OperationRecord::new(
                            "warmup_codex",
                            Some(&node),
                            false,
                            true,
                            format!("第 {writer}-{step} 次"),
                            None,
                        );
                        store.append_operation(&record).unwrap();
                    }
                });
            }
        });
        let operations = store.operations().unwrap();
        assert_eq!(operations.len(), 80, "并发写入不得丢记录");
        let leftovers = fs::read_dir(store.root())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "tmp"))
            .count();
        assert_eq!(leftovers, 0, "唯一临时文件不得残留");
    }

    #[test]
    fn skips_corrupt_operation_lines_instead_of_failing() {
        let (_temp, store) = store();
        fs::create_dir_all(store.root()).unwrap();
        let node = ManagedNode::new("local", "本机 Windows", NodeTarget::Local);
        let record = OperationRecord::new("recover_node", Some(&node), false, true, "恢复", None);
        let mut text = serde_json::to_string(&record).unwrap();
        text.push('\n');
        text.push_str("{ not json\n");
        fs::write(store.operations_path(), text).unwrap();
        assert_eq!(store.operations().unwrap(), vec![record]);
    }

    #[test]
    fn invalid_json_is_reported_with_its_path() {
        let (_temp, store) = store();
        fs::create_dir_all(store.root()).unwrap();
        fs::write(store.nodes_path(), "{ broken").unwrap();
        let error = store.nodes().expect_err("invalid nodes.json must fail");
        match error {
            StoreError::Json { path, .. } => assert!(path.ends_with("nodes.json")),
            other => panic!("unexpected error: {other}"),
        }
    }
    #[test]
    fn independent_processes_serialize_node_edits_and_first_run_seeding() {
        const ROOT: &str = "ACCT_TEST_DESKTOP_LOCK_ROOT";
        if let Some(root) = env::var_os(ROOT) {
            let store = DesktopStore::with_root(root);
            let id = std::process::id().to_string();
            store
                .edit_nodes(|nodes| {
                    std::thread::sleep(Duration::from_millis(25));
                    nodes.push(ManagedNode::new(id, "fixture", NodeTarget::Local));
                    Ok(())
                })
                .unwrap();
            return;
        }
        let (_temp, store) = store();
        let children: Vec<_> = (0..4).map(|_| {
            std::process::Command::new(env::current_exe().unwrap())
                .args(["--exact","store::tests::independent_processes_serialize_node_edits_and_first_run_seeding"])
                .env(ROOT, store.root())
                .stdout(std::process::Stdio::null())
                .spawn().unwrap()
        }).collect();
        for mut child in children {
            assert!(child.wait().unwrap().success());
        }
        let nodes = store.nodes().unwrap();
        assert_eq!(nodes[0].id, LOCAL_NODE_ID);
        assert_eq!(nodes.len(), 5);
    }

    #[test]
    fn timeline_recovers_invalid_utf8_and_sanitizes_legacy_rows_before_rewrite() {
        let (_temp, store) = store();
        fs::create_dir_all(store.root()).unwrap();
        let mut record = OperationRecord::new("verify", None, false, true, "ok", None);
        record.node_id = Some("api_key=fixture-hidden".into());
        let mut bytes = serde_json::to_vec(&record).unwrap();
        bytes.extend_from_slice(b"\n\xff\n{broken");
        fs::write(store.operations_path(), bytes).unwrap();
        assert_eq!(store.operations().unwrap(), [record.sanitized()]);
        store.append_operation(&record).unwrap();
        let text = fs::read_to_string(store.operations_path()).unwrap();
        assert!(!text.contains("fixture-hidden"));
        assert_eq!(text.lines().count(), 2);
    }

    #[test]
    fn annotations_do_not_echo_secrets_or_replace_the_last_good_file() {
        let (_temp, store) = store();
        let prefs = DesktopPreferences::default();
        let path = store.magpie_annotations_path(&prefs);
        let original = "annotations = []";
        store.save_magpie_annotations(&prefs, original).unwrap();
        let text = "api_key = \"fixture-hidden\"";
        assert!(store.save_magpie_annotations(&prefs, text).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        assert!(!parse_magpie_annotations("annotations = [fixture-hidden")
            .unwrap_err()
            .to_string()
            .contains("fixture-hidden"));
        fs::write(&path, text).unwrap();
        let state = store.read_magpie_annotations(&prefs);
        assert!(state.error.is_some());
        assert!(!state.text.contains("fixture-hidden"));
    }

    #[test]
    fn annotations_refuse_config_and_non_files() {
        let (tmp, store) = store();
        let config = tmp.path().join("config.toml");
        fs::write(&config, "preserved").unwrap();
        let check = |path: &Path| {
            let prefs = DesktopPreferences {
                magpie_annotations_path: Some(display(path)),
                ..Default::default()
            };
            assert!(store
                .save_magpie_annotations(&prefs, "annotations = []")
                .is_err());
            assert!(store.read_magpie_annotations(&prefs).error.is_some());
        };
        check(tmp.path());
        check(&config);
        check(&tmp.path().join("CONFIG.TOML"));
        #[cfg(windows)]
        for name in ["config.toml.", "config.toml ", "config.toml:stream"] {
            check(&tmp.path().join(name));
        }
        let link = tmp.path().join("annotations.toml");
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&config, &link);
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&config, &link);
        if linked.is_ok() {
            check(&link);
            assert!(link.is_symlink());
        }
        assert_eq!(fs::read_to_string(config).unwrap(), "preserved");
    }

    #[cfg(windows)]
    #[test]
    fn mounted_profile_allows_store_and_annotations_but_blocks_internal_junctions() {
        let tmp = tempfile::tempdir().unwrap();
        let profile = tmp.path().join("profile");
        let mount = tmp.path().join("mounted");
        let outside = tmp.path().join("outside");
        fs::create_dir(&profile).unwrap();
        fs::create_dir(&outside).unwrap();
        let junction = |link: &Path, target: &Path| {
            let output = std::process::Command::new("cmd.exe")
                .args(["/d", "/c", "mklink", "/j"])
                .arg(link)
                .arg(target)
                .output()
                .unwrap();
            assert!(output.status.success(), "{link:?}: {output:?}");
        };
        junction(&mount, &profile);
        let local = mount.join("AppData").join("Local");
        let store = DesktopStore::from_local_app_data(local.clone());
        assert_eq!(store.nodes().unwrap(), default_nodes());
        let record = OperationRecord::new("switch", None, false, true, "ok", None);
        store.append_operation(&record).unwrap();
        assert_eq!(store.operations().unwrap(), [record]);
        let prefs = DesktopPreferences {
            magpie_annotations_path: Some(display(&local.join("custom/notes.toml"))),
            ..Default::default()
        };
        store.save_preferences(&prefs).unwrap();
        assert_eq!(store.preferences().unwrap(), prefs);
        for p in [&prefs, &DesktopPreferences::default()] {
            store
                .save_magpie_annotations(p, "annotations = []")
                .unwrap();
            assert_eq!(store.read_magpie_annotations(p).text, "annotations = []");
        }
        assert!(profile
            .join("AppData/Local/AccountSwitcher/desktop/desktop.lock")
            .is_file());
        let explicit = DesktopStore::with_root(&mount);
        explicit.save_preferences(&prefs).unwrap();
        assert_eq!(explicit.preferences().unwrap(), prefs);

        let redirect = store.root.join("redirect");
        junction(&redirect, &outside);
        for path in [redirect.join("nested/notes.toml"), redirect.clone()] {
            let prefs = DesktopPreferences {
                magpie_annotations_path: Some(display(&path)),
                ..Default::default()
            };
            assert!(store
                .save_magpie_annotations(&prefs, "annotations = []")
                .is_err());
            assert!(store.read_magpie_annotations(&prefs).error.is_some());
        }
        let lock = store.root.join("desktop.lock");
        fs::remove_file(&lock).unwrap();
        junction(&lock, &outside);
        assert!(store.preferences().is_err());
        let second = DesktopStore::from_local_app_data(mount.clone());
        junction(&mount.join("AccountSwitcher"), &outside);
        assert!(second.nodes().is_err());
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }

    #[test]
    fn checked_files_refuse_oversized_inputs_and_indirect_targets() {
        let (_temp, store) = store();
        fs::create_dir_all(store.root()).unwrap();
        let path = store.preferences_path();
        fs::File::create(&path)
            .unwrap()
            .set_len(MAX_FILE_BYTES + 1)
            .unwrap();
        assert!(store.preferences().is_err());
        assert_eq!(path.metadata().unwrap().len(), MAX_FILE_BYTES + 1);
        let link = store.nodes_path();
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&path, &link);
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&path, &link);
        if linked.is_ok() {
            assert!(store.nodes().is_err());
            assert!(store.save_nodes(&[]).is_err());
            assert!(link.is_symlink());
        }
    }
}

#[cfg(test)]
mod enrollment_marker_tests {
    use super::*;
    #[test]
    fn enrollment_record_survives_restart_blocks_overwrite_and_never_clears_by_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let store = DesktopStore::with_root(tmp.path());
        let marker = EnrollmentMarker {
            version: 1,
            host: acct_peer::HostBinding {
                host_id: "a".repeat(64),
                endpoint: "192.168.1.1:34177".parse().unwrap(),
                host_fingerprint: "b".repeat(64),
            },
            host_scope: "c".repeat(64),
            route: "d".repeat(64),
            executable: Some("e".repeat(64)),
            agent_scope: Some("f".repeat(64)),
            device_id: Some("1".repeat(64)),
            generation: None,
            rotation_proof_id: None,
            phase: EnrollmentPhase::Inviting,
        };
        assert!(store.enrollment_pending().unwrap().is_none());
        let guard = store.reserve_enrollment().unwrap();
        store
            .set_enrollment_pending(&guard, None, Some(&marker))
            .unwrap();
        assert!(matches!(
            store.reserve_enrollment(),
            Err(StoreError::EnrollmentInFlight)
        ));
        drop(guard);
        let reopened = DesktopStore::with_root(tmp.path());
        assert_eq!(reopened.enrollment_pending().unwrap(), Some(marker.clone()));
        let guard = reopened.reserve_enrollment().unwrap();
        let mut wrong = marker.clone();
        wrong.route = "2".repeat(64);
        assert!(reopened
            .set_enrollment_pending(&guard, Some(&wrong), None)
            .is_err());
        assert!(reopened
            .set_enrollment_pending(&guard, None, Some(&wrong))
            .is_err());
        reopened
            .set_enrollment_pending(&guard, Some(&marker), None)
            .unwrap();
        assert!(reopened.enrollment_pending().unwrap().is_none());
    }
    #[test]
    fn malformed_marker_remains_blocked() {
        let tmp = tempfile::tempdir().unwrap();
        let store = DesktopStore::with_root(tmp.path());
        let guard = store.reserve_enrollment().unwrap();
        fs::write(store.enrollment_path(), br#"{"version":99,"pending":null}"#).unwrap();
        assert!(store.enrollment_pending().is_err());
        assert!(store.set_enrollment_pending(&guard, None, None).is_err());
    }
}
