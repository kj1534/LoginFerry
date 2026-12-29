//! The two CLI settings keys owned by the Linux 1.6.4 billing switch.
//! The journal stores only typed before/after values and physical generations,
//! not arbitrary settings contents. Never create or overwrite an unknown route.
#[cfg(any(unix, test))]
use super::slots::AgyOAuthTokenFile;
use super::SavedAppStorageValue as Saved;
#[cfg(any(unix, test))]
use crate::{
    native_lock::marker_version,
    vault::{atomic_write, encode_json, remove_file},
    CoreError,
};
use serde::{Deserialize, Serialize};
#[cfg(any(unix, test))]
use serde_json::{Map, Value};
#[cfg(any(unix, test))]
use sha2::{Digest, Sha256};
#[cfg(any(unix, test))]
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};
#[cfg(any(unix, test))]
const LIMIT: usize = 1024 * 1024;

#[cfg(any(unix, test))]
fn blocked() -> CoreError {
    CoreError::RecoveryRequired("The original AGY CLI settings route or file generation could not be confirmed. Preserve the transaction, native credential and settings; no automatic overwrite or restart is authorized".into())
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Owned {
    gcp_existed: bool,
    project: Saved,
    location: Saved,
}
#[cfg(any(unix, test))]
impl Owned {
    fn read(root: &Map<String, Value>) -> Result<Self, CoreError> {
        let (gcp_existed, gcp) = match root.get("gcp") {
            None => (false, None),
            Some(Value::Object(o)) => (true, Some(o)),
            _ => return Err(blocked()),
        };
        Ok(Self {
            gcp_existed,
            project: Saved::from_option(gcp.and_then(|g| g.get("project")).cloned()),
            location: Saved::from_option(gcp.and_then(|g| g.get("location")).cloned()),
        })
    }
    fn desired(before: &Self, token: &AgyOAuthTokenFile) -> Result<Self, CoreError> {
        if !token.region_is_consistent() {
            return Err(blocked());
        }
        if token.auth_method_str() == Some("consumer") {
            if token.project_id.is_some() || token.effective_location().is_some() {
                return Err(CoreError::RecoveryRequired("The native consumer credential still records project or region routing. Preserve it and confirm the billing mode through native reauthorization before changing settings".into()));
            }
            return Ok(Self {
                gcp_existed: before.gcp_existed,
                project: Saved::Absent,
                location: Saved::Absent,
            });
        }
        if !token.is_business() {
            return Err(blocked());
        }
        let project = token
            .project_id
            .as_deref()
            .filter(|p| !p.trim().is_empty() && *p == p.trim())
            .ok_or_else(blocked)?;
        let location = token
            .effective_location()
            .filter(|p| !p.trim().is_empty())
            .ok_or_else(blocked)?;
        Ok(Self {
            gcp_existed: true,
            project: Saved::Present(Value::String(project.into())),
            location: Saved::Present(Value::String(location.into())),
        })
    }
    fn same_keys(&self, other: &Self) -> bool {
        self.project == other.project && self.location == other.location
    }
    fn apply(&self, root: &mut Map<String, Value>) -> Result<(), CoreError> {
        let wants_container =
            self.gcp_existed || self.project != Saved::Absent || self.location != Saved::Absent;
        if !root.contains_key("gcp") {
            if !wants_container {
                return Ok(());
            }
            root.insert("gcp".into(), Value::Object(Map::new()));
        }
        let gcp = root
            .get_mut("gcp")
            .and_then(Value::as_object_mut)
            .ok_or_else(blocked)?;
        for (key, value) in [("project", &self.project), ("location", &self.location)] {
            match value {
                Saved::Absent => {
                    gcp.remove(key);
                }
                Saved::Present(v) => {
                    gcp.insert(key.into(), v.clone());
                }
            }
        }
        // If the operation created an empty parent, restore its absence only
        // when there are no unrelated keys left. Never discard external keys.
        if !wants_container && gcp.is_empty() {
            root.remove("gcp");
        }
        Ok(())
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileReceipt {
    object: [u8; 32],
    generation: [u8; 32],
}
#[cfg(any(unix, test))]
fn object(file: &File) -> Result<[u8; 32], CoreError> {
    let mut hash = Sha256::new();
    hash.update(b"LoginFerry.agy-cli-settings-object.v1\0");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = file.metadata()?;
        if !m.is_file() || m.nlink() != 1 || m.ino() == 0 {
            return Err(blocked());
        }
        hash.update(m.dev().to_be_bytes());
        hash.update(m.ino().to_be_bytes());
        hash.update(m.uid().to_be_bytes());
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: live file handle and writable initialized structure.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if info.nNumberOfLinks != 1
            || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (info.nFileIndexHigh == 0 && info.nFileIndexLow == 0)
        {
            return Err(blocked());
        }
        for v in [
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
            info.ftCreationTime.dwHighDateTime,
            info.ftCreationTime.dwLowDateTime,
        ] {
            hash.update(v.to_be_bytes());
        }
    }
    Ok(hash.finalize().into())
}

#[cfg(any(unix, test))]
struct Snapshot {
    receipt: Option<FileReceipt>,
    raw: Option<Vec<u8>>,
    root: Map<String, Value>,
    owned: Owned,
}
#[cfg(any(unix, test))]
impl Snapshot {
    fn read(path: &Path) -> Result<Self, CoreError> {
        let prior = marker_version(path)?;
        let Some(generation) = prior else {
            if marker_version(path)?.is_some() {
                return Err(blocked());
            }
            let root = Map::new();
            let owned = Owned::read(&root)?;
            return Ok(Self {
                receipt: None,
                raw: None,
                root,
                owned,
            });
        };
        let mut file = File::open(path)?;
        let physical = object(&file)?;
        if file.metadata()?.len() > LIMIT as u64 {
            return Err(blocked());
        }
        let mut raw = Vec::new();
        (&mut file).take((LIMIT + 1) as u64).read_to_end(&mut raw)?;
        if raw.len() > LIMIT
            || marker_version(path)? != Some(generation)
            || object(&File::open(path)?)? != physical
        {
            return Err(blocked());
        }
        let root = serde_json::from_slice::<Map<String, Value>>(&raw).map_err(|_| blocked())?;
        let owned = Owned::read(&root)?;
        Ok(Self {
            receipt: Some(FileReceipt {
                object: physical,
                generation,
            }),
            raw: Some(raw),
            root,
            owned,
        })
    }
    fn require_unchanged(&self, path: &Path) -> Result<(), CoreError> {
        let current = Self::read(path)?;
        if current.receipt != self.receipt || current.raw != self.raw {
            return Err(blocked());
        }
        Ok(())
    }
}
/// The protected journal payload records each owned key (including absence or
/// JSON null) and the exact file generation. The after/rollback receipts are
/// written only after readback. A crash before receipt publication stays fenced.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsRouteRecord {
    before: Owned,
    after: Owned,
    before_file: Option<FileReceipt>,
    changed: bool,
    written_file: Option<FileReceipt>,
    restored_file: Option<FileReceipt>,
    restored_absence: bool,
}
#[cfg(any(unix, test))]
fn path(root: &Path) -> PathBuf {
    root.join("antigravity-cli/settings.json")
}
#[cfg(any(unix, test))]
pub(super) struct Plan {
    file: PathBuf,
    before: Snapshot,
    record: SettingsRouteRecord,
}
#[cfg(any(unix, test))]
impl Plan {
    pub(super) fn prepare(root: &Path, token: &AgyOAuthTokenFile) -> Result<Self, CoreError> {
        let file = path(root);
        let before = Snapshot::read(&file)?;
        let after = Owned::desired(&before.owned, token)?;
        let changed = before.owned != after;
        let record = SettingsRouteRecord {
            before: before.owned.clone(),
            after,
            before_file: before.receipt.clone(),
            changed,
            written_file: None,
            restored_file: None,
            restored_absence: false,
        };
        Ok(Self {
            file,
            before,
            record,
        })
    }
    pub(super) fn evidence(&self) -> Result<[u8; 32], CoreError> {
        let mut h = Sha256::new();
        h.update(b"LoginFerry.agy-cli-settings-review.v1\0");
        h.update(encode_json(&self.record)?);
        if let Some(raw) = &self.before.raw {
            h.update([1]);
            h.update(Sha256::digest(raw));
        } else {
            h.update([0]);
        }
        Ok(h.finalize().into())
    }
    pub(super) fn is_noop(&self) -> bool {
        !self.record.changed
    }
    pub(super) fn record(&self) -> SettingsRouteRecord {
        self.record.clone()
    }
    pub(super) fn require_target(&self, token: &AgyOAuthTokenFile) -> Result<(), CoreError> {
        if Owned::desired(&self.record.before, token)? != self.record.after {
            return Err(blocked());
        }
        Ok(())
    }
    pub(super) fn require_original(&self) -> Result<(), CoreError> {
        self.before.require_unchanged(&self.file)
    }
    pub(super) fn apply(self, record: &mut SettingsRouteRecord) -> Result<(), CoreError> {
        self.require_original()?;
        if record.before != self.record.before
            || record.after != self.record.after
            || record.before_file != self.record.before_file
        {
            return Err(blocked());
        }
        if !record.changed {
            return Ok(());
        }
        let mut root = self.before.root.clone();
        record.after.apply(&mut root)?;
        self.require_original()?;
        atomic_write(&self.file, &encode_json(&root)?)?;
        let after = Snapshot::read(&self.file)?;
        if after.root != root || after.owned != record.after {
            return Err(blocked());
        }
        record.written_file = Some(after.receipt.ok_or_else(blocked)?);
        Ok(())
    }
}
#[cfg(any(unix, test))]
impl SettingsRouteRecord {
    /// Verify an actual written receipt before provider start; after the
    /// provider starts unrelated settings may change, but owned keys must not.
    pub(super) fn require_target_now(
        &self,
        root: &Path,
        token: &AgyOAuthTokenFile,
    ) -> Result<(), CoreError> {
        let current = Snapshot::read(&path(root))?;
        if self.after != Owned::desired(&self.before, token)?
            || !current.owned.same_keys(&self.after)
        {
            return Err(blocked());
        }
        if self.changed {
            let written = self.written_file.as_ref().ok_or_else(blocked)?;
            if current.receipt.as_ref().map(|r| r.object) != Some(written.object) {
                return Err(blocked());
            }
        } else if current.receipt.as_ref().map(|r| r.object)
            != self.before_file.as_ref().map(|r| r.object)
        {
            return Err(blocked());
        }
        Ok(())
    }
    // Read-only assessment used before any recovery service action. A matching
    // original version proves no settings write; a written receipt must still
    // identify the same entity and exact two owned values.
    fn rollback_state(&self, current: &Snapshot) -> Result<bool, CoreError> {
        if !self.changed {
            return if current.owned.same_keys(&self.before)
                && current.receipt.as_ref().map(|r| r.object)
                    == self.before_file.as_ref().map(|r| r.object)
            {
                Ok(false)
            } else {
                Err(blocked())
            };
        }
        if current.receipt == self.before_file && current.owned == self.before {
            return Ok(false);
        }
        if self.restored_absence && current.receipt.is_none() {
            return Ok(false);
        }
        if self.restored_file.as_ref().is_some_and(|r| {
            current
                .receipt
                .as_ref()
                .is_some_and(|v| v.object == r.object)
        }) && current.owned.same_keys(&self.before)
        {
            return Ok(false);
        }
        if self.written_file.as_ref().is_some_and(|r| {
            current
                .receipt
                .as_ref()
                .is_some_and(|v| v.object == r.object)
        }) && current.owned.same_keys(&self.after)
        {
            return Ok(true);
        }
        Err(blocked())
    }
    pub(super) fn review_rollback(&self, root: &Path) -> Result<(), CoreError> {
        self.rollback_state(&Snapshot::read(&path(root))?)
            .map(|_| ())
    }
    pub(super) fn require_restored(&self, root: &Path) -> Result<(), CoreError> {
        if self.rollback_state(&Snapshot::read(&path(root))?)? {
            return Err(blocked());
        }
        Ok(())
    }
    pub(super) fn restore(&mut self, root: &Path) -> Result<bool, CoreError> {
        let file = path(root);
        let current = Snapshot::read(&file)?;
        if !self.rollback_state(&current)? {
            return Ok(false);
        }
        let mut merged = current.root.clone();
        self.before.apply(&mut merged)?;
        current.require_unchanged(&file)?;
        if self.before_file.is_none() && merged.is_empty() {
            remove_file(&file)?;
            if Snapshot::read(&file)?.receipt.is_some() {
                return Err(blocked());
            }
            self.restored_absence = true;
        } else {
            atomic_write(&file, &encode_json(&merged)?)?;
            let after = Snapshot::read(&file)?;
            if after.root != merged || !after.owned.same_keys(&self.before) {
                return Err(blocked());
            }
            self.restored_file = Some(after.receipt.ok_or_else(blocked)?);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn token(method: &str, project: Option<&str>, location: Option<&str>) -> AgyOAuthTokenFile {
        let raw = json!({"token":{"refresh_token":"fixture-only","access_token":"fixture-only"},"id_token_email":"fixture@example.test","auth_method":method,"project_id":project,"location":location});
        super::super::slots::parse_cli_token(&serde_json::to_vec(&raw).unwrap()).unwrap()
    }
    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join(".gemini");
        std::fs::create_dir_all(root.join("antigravity-cli")).unwrap();
        let val = json!({"unrelated":{"x":1},"gcp":{"project":"old-project","location":"old-region","other":true}});
        atomic_write(&path(&root), &encode_json(&val).unwrap()).unwrap();
        (t, root)
    }
    #[test]
    fn only_owned_keys_change_and_recovery_preserves_unrelated_same_entity_edit() {
        let (_t, root) = fixture();
        let plan = Plan::prepare(&root, &token("consumer", None, None)).unwrap();
        let mut record = plan.record();
        plan.apply(&mut record).unwrap();
        assert_eq!(
            Snapshot::read(&path(&root)).unwrap().root,
            json!({"gcp":{"other":true},"unrelated":{"x":1}})
                .as_object()
                .unwrap()
                .clone()
        );
        // Native in-place update on same object: unrelated keys are preserved.
        std::fs::write(
            path(&root),
            encode_json(&json!({"unrelated":{"x":2},"gcp":{"other":false}})).unwrap(),
        )
        .unwrap();
        record.restore(&root).unwrap();
        assert_eq!(Snapshot::read(&path(&root)).unwrap().root,json!({"gcp":{"project":"old-project","location":"old-region","other":false},"unrelated":{"x":2}}).as_object().unwrap().clone());
        record.restore(&root).unwrap(); // durable receipt is idempotent
    }
    #[test]
    fn changed_file_or_unverified_postwrite_does_not_authorize_rollback() {
        let (_t, root) = fixture();
        let plan =
            Plan::prepare(&root, &token("gcp", Some("next-project"), Some("global"))).unwrap();
        let mut record = plan.record();
        let old = record.clone();
        plan.apply(&mut record).unwrap();
        assert!(old.review_rollback(&root).is_err()); // crash before writing receipt
        assert!(record.review_rollback(&root).is_ok());
        std::fs::write(
            path(&root),
            encode_json(&json!({"gcp":{"project":"different","location":"global"}})).unwrap(),
        )
        .unwrap();
        assert!(record.restore(&root).is_err());
        assert_eq!(
            Snapshot::read(&path(&root)).unwrap().root["gcp"]["project"],
            "different"
        );
        assert!(Plan::prepare(&root, &token("gcp", Some("new"), None)).is_err());
    }
    #[test]
    fn consumer_with_stale_location_or_region_is_never_a_settings_clear_instruction() {
        let (_t, root) = fixture();
        let before = std::fs::read(path(&root)).unwrap();
        let mut stale = token("consumer", None, Some("global"));
        assert!(Plan::prepare(&root, &stale).is_err());
        stale.location = None;
        stale.extra.insert("region".into(), json!("global"));
        assert!(Plan::prepare(&root, &stale).is_err());
        assert_eq!(std::fs::read(path(&root)).unwrap(), before);
    }
    #[test]
    fn same_bytes_replacement_blocks_staged_mutation() {
        let (_t, root) = fixture();
        let plan =
            Plan::prepare(&root, &token("gcp", Some("next-project"), Some("global"))).unwrap();
        let raw = std::fs::read(path(&root)).unwrap();
        atomic_write(&path(&root), &raw).unwrap();
        let mut record = plan.record();
        assert!(plan.apply(&mut record).is_err());
        assert_eq!(std::fs::read(path(&root)).unwrap(), raw);
    }
}
