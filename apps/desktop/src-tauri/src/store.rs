//! 桌面端自有数据持久化。
//!
//! 这里只保存桌面壳自己的配置：节点清单、界面偏好、操作时间线与 Magpie 标注文件。
//! 账号、凭据、事务与进程状态一律由 `acct` 持有，本模块不读取也不缓存它们。

use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use acct_protocol::{MagpieAnnotation, MagpieAnnotationSource};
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

    fn lock(&self) -> Result<fs::File, StoreError> {
        let path = self.root.join("desktop.lock");
        let acquire = || -> io::Result<fs::File> {
            self.prepare_parent(&path)?;
            let mut options = fs::OpenOptions::new();
            options.read(true).write(true).create(true).truncate(false);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                // FILE_SHARE_READ | FILE_SHARE_WRITE. Prevent replacing a held lock.
                // FILE_FLAG_OPEN_REPARSE_POINT prevents following a substituted link.
                options.share_mode(3).custom_flags(0x0020_0000);
            }
            let file = options.open(&path)?;
            self.check_path(&path)?;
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

const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

fn check_size(size: u64) -> io::Result<()> {
    if size > MAX_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "文件超过 16 MiB",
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
        self.check_path(path)?;
        let file = fs::File::open(path)?;
        check_size(file.metadata()?.len())?;
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes)?;
        check_size(bytes.len() as u64)?;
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
            temp.write_all(bytes)?;
            temp.as_file().sync_all()?;
            self.check_path(path)?;
            temp.persist(path).map_err(|error| error.error)?;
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
