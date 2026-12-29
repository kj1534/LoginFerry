//! Unix native credential file layout. Only fixed provider token filenames are
//! observed. Session/credential-user-scope markers and ADC files are excluded.
use super::{parse_cli_token, AgyOAuthTokenFile};
use crate::{
    vault::{atomic_write, encode_json, read_bytes},
    CoreError,
};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnixLayout {
    Legacy,
    Unified,
}

impl UnixLayout {
    pub(crate) fn cli(self) -> &'static str {
        match self {
            Self::Legacy => "antigravity-cli/antigravity-oauth-token",
            Self::Unified => super::super::windows::UNIFIED_CLI_PATH,
        }
    }
    pub(crate) fn desktop(self) -> &'static str {
        match self {
            Self::Legacy => "jetski-standalone-oauth-token",
            Self::Unified => super::super::windows::UNIFIED_DESKTOP_PATH,
        }
    }
    pub(crate) fn platform(self) -> &'static str {
        match self {
            Self::Legacy => "linux",
            Self::Unified => "linux-unified",
        }
    }
}

// Include existence (even empty token files) in the layout decision: an empty
// file at an alternate token path is still unexplained provider state. The
// unrelated 0-byte session marker is deliberately NOT a credential path.
pub(crate) struct Sources {
    pub(crate) layout: Option<UnixLayout>,
    pub(crate) cli: Option<Vec<u8>>,
    pub(crate) desktop: Option<Vec<u8>>,
}
impl Sources {
    pub(crate) fn read(root: &Path) -> Result<Self, CoreError> {
        let pair = |layout: UnixLayout| -> Result<_, CoreError> {
            Ok([
                read_bytes(&root.join(layout.cli()), true)?,
                read_bytes(&root.join(layout.desktop()), true)?,
            ])
        };
        let old = pair(UnixLayout::Legacy)?;
        let new = pair(UnixLayout::Unified)?;
        let exists = |pair: &[Option<Vec<u8>>; 2]| pair.iter().any(Option::is_some);
        let (layout, [cli, desktop]) = match (exists(&old), exists(&new)) {
            (true, true) => {
                return Err(CoreError::blocked(
                    super::super::windows::STORAGE_CONFLICT_MESSAGE,
                ))
            }
            (true, false) => (Some(UnixLayout::Legacy), old),
            (false, true) => (Some(UnixLayout::Unified), new),
            (false, false) => (None, [None, None]),
        };
        let value = Self {
            layout,
            cli,
            desktop,
        };
        // Both active files must agree, never first-file fallback.
        value.selected()?;
        Ok(value)
    }
    pub(crate) fn selected(&self) -> Result<Option<Vec<u8>>, CoreError> {
        let cli = self.cli.as_ref().filter(|raw| !raw.is_empty());
        let desktop = self.desktop.as_ref().filter(|raw| !raw.is_empty());
        use acct_protocol::AgyCredentialSource as C;
        let (cli_label, desktop_label) = match self.layout {
            Some(UnixLayout::Legacy) => (C::LegacyCli, C::LegacyDesktop),
            Some(UnixLayout::Unified) => (C::UnifiedCli, C::UnifiedDesktop),
            None => (C::NativeSource, C::NativeSource),
        };
        super::super::windows::select_active_sources_labeled([
            (cli_label, cli.cloned()),
            (desktop_label, desktop.cloned()),
        ])
    }
    pub(crate) fn require_layout(&self, layout: UnixLayout) -> Result<(), CoreError> {
        if self.layout.is_some_and(|observed| observed != layout) {
            return Err(CoreError::blocked("The existing AGY credential layout disagrees with the verified native version; preserve the files and reauthorize in the supported layout"));
        }
        Ok(())
    }
}

// Evidence: the older Linux/WSL native quota baseline used the legacy paths;
// a user-provided real AGY 1.6.4 Linux trace proves unified paths. Do not
// extrapolate the missing transition or future releases from their numbers.
pub(crate) fn verified_version_layout(version: &str) -> Option<UnixLayout> {
    let parts = version
        .split('.')
        .map(|p| p.parse::<u64>())
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let [major, minor, patch] = parts.as_slice() else {
        return None;
    };
    if (*major, *minor, *patch) <= (1, 5, 27) {
        Some(UnixLayout::Legacy)
    } else if (*major, *minor, *patch) == (1, 6, 4) {
        Some(UnixLayout::Unified)
    } else {
        None
    }
}
pub(crate) fn alternate_isolated_layout_supported(version: &str) -> bool {
    version == "1.6.4"
}
pub(crate) fn choose_layout(root: &Path, version: &str) -> Result<UnixLayout, CoreError> {
    let sources = Sources::read(root)?;
    let layout=verified_version_layout(version).ok_or_else(||CoreError::blocked("The installed AGY version's Unix credential layout has not been verified; no credential was staged or changed"))?;
    if alternate_isolated_layout_supported(version)
        && sources.cli.is_some()
        && sources.desktop.is_none()
    {
        if let Some(observed) = sources.layout {
            return Ok(observed);
        }
    }
    sources.require_layout(layout)?;
    Ok(layout)
}

pub(crate) fn write_isolated(
    root: &Path,
    layout: UnixLayout,
    token: &AgyOAuthTokenFile,
) -> Result<(), CoreError> {
    let sources = Sources::read(root)?;
    sources.require_layout(layout)?;
    // Do not modify a desktop-side source from an isolated CLI profile.
    if sources.desktop.is_some() {
        return Err(CoreError::blocked("An AGY desktop credential source is present in this isolated CLI home; inspect it locally before replacing the CLI credential"));
    }
    atomic_write(&root.join(layout.cli()), &encode_json(token)?)
}
pub(crate) fn read_isolated(
    root: &Path,
    expected: Option<UnixLayout>,
) -> Result<Option<AgyOAuthTokenFile>, CoreError> {
    let sources = Sources::read(root)?;
    if let Some(layout) = expected {
        sources.require_layout(layout)?;
    }
    // CLI source is mandatory for a prepared CLI home. Desktop source is read
    // and compared above, never used to invent the result of a CLI operation.
    sources.cli.as_deref().map(parse_cli_token).transpose()
}

/// Stage A permits only the historically verified legacy writer. Unified and
/// unknown layouts are available for read/save, never a blind legacy write.
#[cfg(test)]
pub(crate) fn require_legacy_staging(root: &Path, version: &str) -> Result<(), CoreError> {
    if choose_layout(root, version)? != UnixLayout::Legacy {
        return Err(CoreError::blocked("Unified AGY credentials can be read and saved. Native credential changes require the unified writer; no credential was staged"));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn reject_unified_home(root: &Path) -> Result<(), CoreError> {
    Sources::read(root)?.require_layout(UnixLayout::Legacy)
}
