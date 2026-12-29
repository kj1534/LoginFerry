//! Provider CLI maintenance metadata; independent of account credentials.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliTool {
    Codex,
    Agy,
    Pi,
}

impl CliTool {
    pub const ALL: [Self; 3] = [Self::Codex, Self::Agy, Self::Pi];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Agy => "agy",
            Self::Pi => "pi",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliActivityState {
    ManagedBusy,
    ProcessPresent,
    /// No matching process was observed; not proof that an arbitrary session is idle.
    IdleObserved,
    Unknown,
    NotInstalled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliActivity {
    pub tool: CliTool,
    pub state: CliActivityState,
    pub process_count: Option<u32>,
    pub managed_busy: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliActivitySnapshot {
    pub tools: Vec<CliActivity>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliInstallSource {
    OfficialNpm,
    /// Recognized AGY per-user installer location; not a signature attestation.
    OfficialAgy,
    Manual,
    Unknown,
    NotInstalled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliUpdateMethod {
    Npm,
    NativeAgy,
    Manual,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliMaintenanceInspection {
    pub tool: CliTool,
    pub installed: Option<bool>,
    pub version: Option<String>,
    pub executable: Option<String>,
    pub install_source: CliInstallSource,
    pub update_method: CliUpdateMethod,
    pub activity: CliActivity,
    pub reason: Option<String>,
    /// Opaque, short-lived precondition. A review must never be reused on a different target.
    pub reviewed_binding: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliUpgradeResult {
    pub tool: CliTool,
    pub previous_version: String,
    pub version: String,
    pub changed: bool,
    pub install_source: CliInstallSource,
}
