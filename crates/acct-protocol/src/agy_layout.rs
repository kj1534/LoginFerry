//! Read-only AGY storage/layout observations. "Present" describes a local
//! readable source, and "Exact" describes a local authorization selector;
//! neither says an OAuth grant is still accepted by Google.
use serde::{Deserialize, Serialize};

macro_rules! layout_enum {
    ($name:ident { $($variant:ident),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($variant),+ }
    };
}
layout_enum!(AgyLayoutPlatform { Windows, Unix });
layout_enum!(AgyUnixCredentialLayout {
    Legacy,
    Unified,
    Mixed,
    Missing,
    Unknown
});
layout_enum!(AgyLayoutVersionState {
    Detected,
    Unavailable,
    Unknown
});
layout_enum!(AgyLayoutMode {
    CredentialManager,
    FileOnly,
    UnixFiles,
    Unknown
});
layout_enum!(AgyLayoutConfiguredMode {
    Enabled,
    Disabled,
    Unset,
    Unknown
});
layout_enum!(AgyLayoutSourceState {
    Missing,
    Present,
    Invalid,
    UnsafeOrUnavailable,
    SessionUnavailable,
    Unknown
});
layout_enum!(AgyLayoutState {
    Current,
    Partial,
    Missing,
    LegacyOnly,
    Conflicting,
    Unknown
});
layout_enum!(AgyLayoutVaultState {
    Missing,
    Loaded,
    Unreadable
});
layout_enum!(AgyLayoutBilling {
    Subscription,
    Gcp,
    Unknown
});
layout_enum!(AgyLayoutRouteState {
    Exact,
    Incomplete,
    Conflicting,
    Unverified,
    PendingRotation,
    Unusable
});
layout_enum!(AgyLayoutAction {
    None,
    NativeReauth,
    ResolveConflict,
    OpenInteractiveUserSession,
    InspectUnsupportedVersion,
    Unknown
});

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgyLayoutSavedSlot {
    /// The account's local display alias, never an auth subject or credential ID.
    pub alias: String,
    pub billing: AgyLayoutBilling,
    pub route: AgyLayoutRouteState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgyCredentialLayoutData {
    pub platform: AgyLayoutPlatform,
    pub agy_version: Option<String>,
    pub version_state: AgyLayoutVersionState,
    pub version_supported: Option<bool>,
    pub mode: AgyLayoutMode,
    pub configured_file_mode: Option<AgyLayoutConfiguredMode>,
    pub mode_matches_configuration: Option<bool>,
    /// For Unix/WSL these describe the single observed layout; mixed sources
    /// are not assumed to be the active native login.
    pub cli: AgyLayoutSourceState,
    pub desktop: AgyLayoutSourceState,
    pub credential_manager: Option<AgyLayoutSourceState>,
    /// Windows legacy probes describe existence only, never a parsed grant.
    pub legacy_cli: Option<AgyLayoutSourceState>,
    pub legacy_desktop: Option<AgyLayoutSourceState>,
    /// Unknown when the provider's API cannot observe presence without fetching a blob.
    pub legacy_credential_manager: Option<AgyLayoutSourceState>,
    #[serde(default)]
    pub unix_file_layout: Option<AgyUnixCredentialLayout>,
    #[serde(default)]
    pub unified_cli: Option<AgyLayoutSourceState>,
    #[serde(default)]
    pub unified_desktop: Option<AgyLayoutSourceState>,
    /// Only metadata presence, not contents, and never copied or changed.
    #[serde(default)]
    pub unified_session_marker: Option<AgyLayoutSourceState>,
    #[serde(default)]
    pub credential_user_scope: Option<AgyLayoutSourceState>,
    /// Variable presence alone does not prove ADC is enabled.
    #[serde(default)]
    pub adc_env_present: bool,
    /// Whether native credential staging for this Unix version/layout is
    /// implemented and supported, not proof of a valid authentication grant.
    #[serde(default)]
    pub unix_native_writes_supported: Option<bool>,
    /// Fixed disagreement categories only; never subject, address, token, or digest.
    #[serde(default)]
    pub conflicts: Vec<crate::AgyCredentialConflict>,
    pub layout_state: AgyLayoutState,
    pub vault_state: AgyLayoutVaultState,
    /// Bounded list; if saved_slot_count is greater than its length, more exist.
    pub saved_slot_count: usize,
    pub saved_slots: Vec<AgyLayoutSavedSlot>,
    pub recommended_action: AgyLayoutAction,
    /// False until there is a supported, verified native old-to-new conversion.
    pub legacy_conversion_verified: bool,
}
