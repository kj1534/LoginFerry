//! Explicit removal proof for a preserved isolated home. This metadata is
//! private and local; it is not part of a portable archive or wire receipt.
use super::*;
use acct_protocol::CodexBackupItemReason as Reason;
use std::time::UNIX_EPOCH;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct RemovedSlot {
    version: u8,
    #[serde(default)]
    confirmed_removed: bool,
    #[serde(default)]
    restore_attempted: bool,
    home: String,
    owner: String,
    auth_digest: String,
    directory_id: String,
    config_digest: String,
    tree_digest: String,
}

fn digest(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))
}
fn component(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_le_bytes());
    hash.update(bytes);
}

#[cfg(unix)]
pub(super) fn directory_id(home: &Path) -> Result<String, CoreError> {
    use std::os::unix::fs::MetadataExt;
    reject_reparse_or_symlink(home)?;
    let meta = fs::symlink_metadata(home)?;
    if !meta.is_dir() {
        return Err(CoreError::blocked("Expected isolated account directory"));
    }
    Ok(format!("{}:{}:{}", meta.dev(), meta.ino(), meta.uid()))
}
#[cfg(windows)]
pub(super) fn directory_id(home: &Path) -> Result<String, CoreError> {
    windows_entry_id(home, true)
}
#[cfg(windows)]
fn windows_entry_id(home: &Path, directory: bool) -> Result<String, CoreError> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    };
    reject_reparse_or_symlink(home)?;
    let file = fs::OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(home)?;
    windows_handle_id(&file, directory)
}
#[cfg(windows)]
pub(super) fn windows_handle_id(file: &fs::File, directory: bool) -> Result<String, CoreError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
    };
    if file.metadata()?.is_dir() != directory {
        return Err(CoreError::blocked("Expected isolated account directory"));
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the retained handle is open and the output structure is valid.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (!directory && info.nNumberOfLinks != 1)
    {
        return Err(CoreError::blocked("Isolated account is a reparse point"));
    }
    Ok(format!(
        "{}:{}:{}:{}:{}",
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
        info.ftCreationTime.dwHighDateTime,
        info.ftCreationTime.dwLowDateTime
    ))
}

// Only names and metadata of sessions are hashed, never their contents. The
// root modification time is deliberately excluded because deleting auth.json
// changes it. Any uninspectable/non-regular/linked or oversized tree is not
// eligible for in-place restore; removal itself may still proceed.
fn tree_digest(home: &Path) -> Result<String, CoreError> {
    fn visit(
        dir: &Path,
        root: bool,
        depth: usize,
        count: &mut usize,
        hash: &mut Sha256,
    ) -> Result<(), CoreError> {
        if depth > 24 {
            return Err(CoreError::blocked(
                "Isolated home proof exceeds depth limit",
            ));
        }
        reject_reparse_or_symlink(dir)?;
        // Reserve a bounded listing before sorting to avoid excessive memory.
        let mut entries = Vec::new();
        for entry in fs::read_dir(dir)? {
            *count += 1;
            if *count > 8192 {
                return Err(CoreError::blocked(
                    "Isolated home proof exceeds entry limit",
                ));
            }
            let entry = entry?;
            if root && same_alias(&entry.file_name().to_string_lossy(), "auth.json") {
                continue;
            }
            entries.push(entry);
        }
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let path = entry.path();
            reject_reparse_or_symlink(&path)?;
            let metadata = fs::symlink_metadata(&path)?;
            component(hash, entry.file_name().as_encoded_bytes());
            if metadata.is_dir() {
                component(hash, b"directory");
                component(hash, directory_id(&path)?.as_bytes());
                visit(&path, false, depth + 1, count, hash)?;
                component(hash, b"end-directory");
            } else if metadata.is_file() {
                component(hash, b"file");
                component(hash, &metadata.len().to_le_bytes());
                let modified = metadata
                    .modified()?
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| {
                        CoreError::blocked("Unverifiable isolated home modification time")
                    })?;
                component(hash, &modified.as_nanos().to_le_bytes());
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if metadata.nlink() != 1 {
                        return Err(CoreError::blocked("Isolated home contains linked files"));
                    }
                    component(hash, &metadata.dev().to_le_bytes());
                    component(hash, &metadata.ino().to_le_bytes());
                    component(hash, &metadata.mode().to_le_bytes());
                    component(hash, &metadata.uid().to_le_bytes());
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    component(hash, windows_entry_id(&path, false)?.as_bytes());
                    component(hash, &metadata.creation_time().to_le_bytes());
                    component(hash, &metadata.file_attributes().to_le_bytes());
                }
            } else {
                return Err(CoreError::blocked(
                    "Isolated home contains unsupported entries",
                ));
            }
        }
        Ok(())
    }
    let mut hash = Sha256::new();
    visit(home, true, 0, &mut 0, &mut hash)?;
    Ok(format!("{:x}", hash.finalize()))
}

fn proof(home: &Path, raw: &[u8]) -> Result<RemovedSlot, CoreError> {
    let owner = parse_auth(raw)?.owner();
    let config = read_bytes(&home.join("config.toml"), false)?
        .ok_or_else(|| CoreError::blocked("Missing isolated account configuration"))?;
    let table: toml::Table = std::str::from_utf8(&config)
        .map_err(|_| CoreError::blocked("Invalid isolated configuration"))?
        .parse()
        .map_err(|_| CoreError::blocked("Invalid isolated configuration"))?;
    if table
        .get("cli_auth_credentials_store")
        .and_then(toml::Value::as_str)
        != Some("file")
    {
        return Err(CoreError::blocked("Isolated profile is not file-only"));
    }
    let id = directory_id(home)?;
    let tree = tree_digest(home)?;
    if directory_id(home)? != id
        || read_bytes(&home.join("config.toml"), false)?.as_deref() != Some(config.as_slice())
    {
        return Err(CoreError::blocked(
            "Isolated home changed during inspection",
        ));
    }
    Ok(RemovedSlot {
        version: 1,
        confirmed_removed: false,
        restore_attempted: false,
        home: home_string(home),
        owner,
        auth_digest: digest(raw),
        directory_id: id,
        config_digest: digest(&config),
        tree_digest: tree,
    })
}

impl Headless {
    fn removed_path(&self, alias: &str) -> Result<PathBuf, CoreError> {
        validate_alias(alias)?;
        #[cfg(windows)]
        let alias = alias.to_ascii_lowercase();
        Ok(self
            .data
            .join("headless-removed")
            .join(format!("{alias}.json")))
    }

    pub(super) fn note_removed(
        &self,
        alias: &str,
        home: &Path,
        raw: &[u8],
    ) -> Result<(), CoreError> {
        let path = self.removed_path(alias)?;
        // Invalidate stale proof before touching auth. If new proof cannot be
        // produced, ordinary removal is still permitted but restore conflicts.
        if read_bytes(&path, true)?.is_some() {
            remove_file(&path)?;
        }
        if let Ok(proof) = proof(home, raw) {
            atomic_write(&path, &encode_json(&proof)?)?;
        }
        Ok(())
    }

    pub(super) fn confirm_removed(
        &self,
        alias: &str,
        home: &Path,
        raw: &[u8],
    ) -> Result<(), CoreError> {
        let path = self.removed_path(alias)?;
        if let Some(bytes) = read_bytes(&path, true)? {
            let mut pending: RemovedSlot = decode_json(&bytes, "pending removed isolated slot")?;
            // The initial proof alone never authorizes a restore. Read back
            // actual absence and unchanged directory after successful remove.
            if pending.confirmed_removed
                || read_bytes(&home.join("auth.json"), true)?.is_some()
                || !proof(home, raw).is_ok_and(|actual| actual == pending)
            {
                return Err(CoreError::blocked(
                    "Isolated removal returned but the original directory proof is no longer confirmed",
                ));
            }
            pending.confirmed_removed = true;
            atomic_write(&path, &encode_json(&pending)?)?;
        }
        Ok(())
    }

    // Callers must hold the exact slot lock for an authoritative apply. A
    // read-only preview can classify a home without creating any lock/files.
    pub(super) fn removed_reason(&self, alias: &str, home: &Path, raw: &[u8]) -> Reason {
        if !home.is_dir() {
            return Reason::DirectoryUnverified;
        }
        if read_bytes(&home.join("auth.json"), true).is_ok_and(|value| value.is_some()) {
            return Reason::AliasConflict;
        }
        if !read_bytes(&home.join("auth.json"), true).is_ok_and(|value| value.is_none()) {
            return Reason::DirectoryUnverified;
        }
        let Ok(Some(bytes)) = self.removed_path(alias).and_then(|p| read_bytes(&p, true)) else {
            return Reason::DirectoryUnverified;
        };
        let Ok(saved): Result<RemovedSlot, _> = decode_json(&bytes, "removed isolated slot") else {
            return Reason::DirectoryUnverified;
        };
        if !saved.confirmed_removed || saved.restore_attempted {
            return Reason::DirectoryUnverified;
        }
        if saved.auth_digest != digest(raw)
            || !parse_auth(raw).is_ok_and(|id| id.owner() == saved.owner)
        {
            return Reason::RemovedGrantChanged;
        }
        if !proof(home, raw).is_ok_and(|mut actual| {
            actual.confirmed_removed = true;
            actual == saved
        }) || !self
            .refresh_snapshot(home, raw, false)
            .ok()
            .is_some_and(|expected| {
                read_bytes(&home.join(".acct-refresh.json"), true)
                    .is_ok_and(|actual| actual.as_deref() == Some(expected.as_slice()))
            })
        {
            return Reason::DirectoryUnverified;
        }
        Reason::RemovedSlotVerified
    }

    /// Record the attempt before any target publication. Keep the proof even
    /// on failure so an uncertain attempt cannot silently admit a stale grant.
    pub(super) fn mark_restore_attempt(
        &self,
        alias: &str,
        home: &Path,
        raw: &[u8],
    ) -> Result<(), CoreError> {
        if self.removed_reason(alias, home, raw) != Reason::RemovedSlotVerified {
            return Err(CoreError::blocked("Removed isolated proof changed"));
        }
        let path = self.removed_path(alias)?;
        let bytes =
            read_bytes(&path, false)?.ok_or_else(|| CoreError::blocked("Removed proof absent"))?;
        let mut saved: RemovedSlot = decode_json(&bytes, "removed isolated slot")?;
        let mut actual = proof(home, raw)?;
        actual.confirmed_removed = true;
        if saved != actual {
            return Err(CoreError::blocked("Removed isolated proof changed"));
        }
        saved.restore_attempted = true;
        atomic_write(&path, &encode_json(&saved)?)
    }
    pub(super) fn verify_restored_proof(
        &self,
        alias: &str,
        home: &Path,
        raw: &[u8],
    ) -> Result<(), CoreError> {
        let bytes = read_bytes(&self.removed_path(alias)?, false)?
            .ok_or_else(|| CoreError::blocked("Removed proof absent"))?;
        let saved: RemovedSlot = decode_json(&bytes, "removed isolated slot")?;
        let mut actual = proof(home, raw)?;
        actual.confirmed_removed = true;
        actual.restore_attempted = true;
        if saved != actual {
            return Err(CoreError::blocked(
                "Restored directory changed during publication",
            ));
        }
        Ok(())
    }
}
