//! Process and crash boundaries for resources shared by independent acct data directories.
//! This is deliberately local to the authenticated OS user. It is not a lock
//! shared with an unmodified original provider/older acct, or between devices.
use crate::{
    vault::{self, OperationLock},
    CoreError,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};

const ROOT: &str = ".loginferry-native-locks";
const FENCE_VERSION: u32 = 1;

#[derive(Debug, Clone)]
pub(crate) enum NativeResource {
    /// A canonical profile/directory resource, shared regardless of the alias
    /// or which LoginFerry data directory opened it.
    Path(PathBuf),
    /// A per-OS-principal native resource not addressed by a file (e.g. WCM
    /// target or the current user's systemd/schtasks administrative slot).
    Principal(&'static str),
    /// Opaque, provider-scoped digest for a locally managed refresh grant.
    Grant([u8; 32]),
}

impl NativeResource {
    pub(crate) fn directory(path: &Path) -> Result<Self, CoreError> {
        Ok(Self::Path(vault::resolved_root(path)?))
    }

    pub(crate) fn file(path: &Path) -> Result<Self, CoreError> {
        Ok(Self::Path(vault::resolved_path(path)?))
    }

    pub(crate) fn key(&self) -> Result<String, CoreError> {
        match self {
            Self::Path(path) => path_digest(b"native-path-v1\0", path),
            Self::Principal(name) => {
                let mut h = Sha256::new();
                h.update(b"native-principal-v1\0");
                h.update(name.as_bytes());
                Ok(format!("{:x}", h.finalize()))
            }
            Self::Grant(private_digest) => {
                let mut h = Sha256::new();
                h.update(b"native-grant-v1\0");
                h.update(private_digest);
                Ok(format!("{:x}", h.finalize()))
            }
        }
    }
}

fn path_digest(domain: &[u8], path: &Path) -> Result<String, CoreError> {
    let mut digest = Sha256::new();
    digest.update(domain);
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        digest.update(path.as_os_str().as_bytes());
    }
    #[cfg(windows)]
    {
        // Existing ancestors use their resolved spelling; Windows' managed
        // suffixes (including headless aliases) are case-insensitive. Normalize
        // the rest as Unicode as well, rather than hashing the caller spelling.
        let path = path
            .to_str()
            .ok_or_else(|| CoreError::blocked("Native resource path must be valid UTF-8"))?;
        digest.update(path.to_uppercase().as_bytes());
    }
    Ok(format!("{:x}", digest.finalize()))
}

const OWNER_DIR: &str = ".loginferry-native-owner";
const OWNER_ID: &str = "owner-id.v1";

fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Bind pending ownership to the actual data directory object and a stable
/// randomly generated local identity. Case-folded text alone is unsuitable:
/// NTFS distinguishes some names Rust's Unicode uppercase expands to the
/// same text, and Unix inode reuse alone must not revive a removed owner.
pub(crate) fn owner_digest(data: &Path, create: bool) -> Result<Option<String>, CoreError> {
    use ring::rand::{SecureRandom, SystemRandom};
    let data = vault::resolved_root(data)?;
    let owner_dir = data.join(OWNER_DIR);
    check_root(&owner_dir, create)?;
    let path = owner_dir.join(OWNER_ID);
    let bytes = match vault::read_bytes(&path, true)? {
        Some(bytes) => bytes,
        None if !create => return Ok(None),
        None => {
            let mut random = [0u8; 32];
            SystemRandom::new()
                .fill(&mut random)
                .map_err(|_| CoreError::Internal("OS randomness unavailable".into()))?;
            let id = random
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let bytes = id.into_bytes();
            // Independent slots can make their first request together. Publish
            // one fully synced identity without replacement rather than taking
            // a data-wide transient owner lock (which would spuriously block
            // an unrelated slot). A concurrent winner is the same owner.
            publish_owner_id(&owner_dir, &path, &bytes)?
        }
    };
    let id = std::str::from_utf8(&bytes).ok().filter(|id| is_digest(id))
        .ok_or_else(|| CoreError::RecoveryRequired("The local native-operation owner identity is invalid; preserve its pending evidence".into()))?;
    let mut digest = Sha256::new();
    digest.update(b"native-owner-object-v1\0");
    object_identity(&data, &mut digest)?;
    digest.update(id.as_bytes());
    Ok(Some(format!("{:x}", digest.finalize())))
}

fn publish_owner_id(owner_dir: &Path, path: &Path, bytes: &[u8]) -> Result<Vec<u8>, CoreError> {
    use std::io::Write;
    vault::check_file(path)?;
    let mut temporary = tempfile::NamedTempFile::new_in(owner_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    temporary.write_all(bytes)?;
    temporary.flush()?;
    temporary.as_file().sync_all()?;
    vault::reject_reparse_or_symlink(owner_dir)?;
    vault::check_file(path)?;
    match temporary.persist_noclobber(path) {
        Ok(_) => {
            #[cfg(unix)]
            fs::File::open(owner_dir)?.sync_all()?;
            Ok(bytes.to_vec())
        }
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
            // Publication is atomic and the winner never replaces this name;
            // no partially written final file is exposed to another slot.
            vault::read_bytes(path, true)?.ok_or_else(|| CoreError::blocked("The native-operation owner identity disappeared during concurrent initialization"))
        }
        Err(error) => Err(error.error.into()),
    }
}

#[cfg(unix)]
fn object_identity(data: &Path, digest: &mut Sha256) -> Result<(), CoreError> {
    use std::os::unix::fs::MetadataExt;
    vault::reject_reparse_or_symlink(data)?;
    let info = fs::symlink_metadata(data)?;
    if !info.is_dir() {
        return Err(CoreError::blocked(
            "Native operation owner is not a directory",
        ));
    }
    digest.update(info.dev().to_be_bytes());
    digest.update(info.ino().to_be_bytes());
    digest.update(info.uid().to_be_bytes());
    Ok(())
}

#[cfg(windows)]
fn object_identity(data: &Path, digest: &mut Sha256) -> Result<(), CoreError> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    };
    vault::reject_reparse_or_symlink(data)?;
    let file = fs::OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(data)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: file is an open handle, outputs are valid for the API call.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if !file.metadata()?.is_dir() || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(CoreError::blocked(
            "Native operation owner is not a direct directory",
        ));
    }
    for part in [
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
        info.ftCreationTime.dwHighDateTime,
        info.ftCreationTime.dwLowDateTime,
    ] {
        digest.update(part.to_be_bytes());
    }
    Ok(())
}

/// A private physical directory version; it is not a path-based identity.
pub(crate) fn object_fingerprint(path: &Path) -> Result<[u8; 32], CoreError> {
    let path = vault::resolved_root(path)?;
    let mut digest = Sha256::new();
    digest.update(b"native-directory-object-v1\0");
    object_identity(&path, &mut digest)?;
    Ok(digest.finalize().into())
}

// The test-only anchor is the synthetic user root. Production resolves the
// actual OS principal's profile, never HOME/USERPROFILE or --data-dir.
pub(crate) fn root_for(_fixture_home: &Path) -> Result<PathBuf, CoreError> {
    #[cfg(not(test))]
    let home = crate::paths::os_home()?.canonicalize()?;
    #[cfg(test)]
    let home = vault::resolved_root(_fixture_home)?;
    Ok(home.join(ROOT))
}

fn check_root(root: &Path, create: bool) -> Result<(), CoreError> {
    vault::reject_reparse_or_symlink(root)?;
    if create && !root.try_exists()? {
        vault::create_private_dir(root)?;
    }
    let meta = match fs::metadata(root) {
        Ok(meta) => meta,
        Err(error) if !create && error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if !meta.is_dir() {
        return Err(CoreError::blocked(
            "Native resource lock location is not a directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
            return Err(CoreError::blocked(
                "Native resource lock directory is not private",
            ));
        }
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fence {
    version: u32,
    owner: String,
    scope: String,
}

fn valid_fence(fence: &Fence) -> bool {
    fence.version == FENCE_VERSION && is_digest(&fence.owner) && is_digest(&fence.scope)
}
fn read_fence(path: &Path) -> Result<Option<Fence>, CoreError> {
    let Some(bytes) = vault::read_bytes(path, true)? else {
        return Ok(None);
    };
    if bytes.len() > 512 {
        return Err(CoreError::RecoveryRequired(
            "Native resource has invalid pending-operation evidence".into(),
        ));
    }
    let fence: Fence = serde_json::from_slice(&bytes).map_err(|_| {
        CoreError::RecoveryRequired(
            "Native resource has unreadable pending-operation evidence; do not remove it manually"
                .into(),
        )
    })?;
    if !valid_fence(&fence) {
        return Err(CoreError::RecoveryRequired(
            "Native resource has unsupported pending-operation evidence".into(),
        ));
    }
    Ok(Some(fence))
}

/// Version of a regular coordination marker. The handle/metadata proves
/// file object identity and write generation without reading its contents.
/// A managed atomic replacement of the same pathname has a different version.
pub(crate) fn marker_version(path: &Path) -> Result<Option<[u8; 32]>, CoreError> {
    vault::check_file(path)?;
    let mut digest = Sha256::new();
    digest.update(b"LoginFerry.recovery-marker-object.v1\0");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let info = match fs::symlink_metadata(path) {
            Ok(info) => info,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if !info.is_file() || info.nlink() != 1 || info.ino() == 0 {
            return Err(CoreError::blocked(
                "Recovery marker file identity cannot be confirmed",
            ));
        }
        digest.update(info.dev().to_be_bytes());
        digest.update(info.ino().to_be_bytes());
        digest.update(info.uid().to_be_bytes());
        digest.update(info.len().to_be_bytes());
        digest.update(info.mtime().to_be_bytes());
        digest.update(info.mtime_nsec().to_be_bytes());
        digest.update(info.ctime().to_be_bytes());
        digest.update(info.ctime_nsec().to_be_bytes());
    }
    #[cfg(windows)]
    {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::{
            FileBasicInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
            FILE_SHARE_WRITE,
        };
        // Metadata-only handle. No read access is requested to a journal,
        // even on an old format containing authentication material.
        let file = match fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: live metadata handle and writable Win32 structure.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if !file.metadata()?.is_file()
            || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || info.nNumberOfLinks != 1
            || (info.nFileIndexHigh == 0 && info.nFileIndexLow == 0)
            || (info.ftCreationTime.dwHighDateTime == 0 && info.ftCreationTime.dwLowDateTime == 0)
        {
            return Err(CoreError::blocked(
                "Recovery marker file identity cannot be confirmed",
            ));
        }
        let mut basic = FILE_BASIC_INFO::default();
        // SAFETY: same live metadata-only handle, sized writable structure.
        if unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileBasicInfo,
                (&mut basic as *mut FILE_BASIC_INFO).cast(),
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        if basic.ChangeTime <= 0 || basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(CoreError::blocked(
                "Recovery marker write generation cannot be confirmed",
            ));
        }
        // Include NTFS change time, not merely user-settable LastWriteTime.
        // LastAccessTime is intentionally not included.
        digest.update(basic.ChangeTime.to_be_bytes());
        for value in [
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
            info.ftCreationTime.dwHighDateTime,
            info.ftCreationTime.dwLowDateTime,
            info.ftLastWriteTime.dwHighDateTime,
            info.ftLastWriteTime.dwLowDateTime,
            info.nFileSizeHigh,
            info.nFileSizeLow,
        ] {
            digest.update(value.to_be_bytes());
        }
    }
    Ok(Some(digest.finalize().into()))
}

/// Read-only, typed evidence from the actual original native resource scope.
/// This proves no write permission and never creates a lock or owner marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NativeFenceObservation {
    Clear,
    Owned {
        present: u32,
        total: u32,
        generation: Option<[u8; 32]>,
    },
    Foreign,
    ScopeMismatch,
    Busy,
    Unavailable,
}

pub(crate) fn inspect_scope(
    data: &Path,
    fixture_home: &Path,
    resources: &[NativeResource],
) -> NativeFenceObservation {
    fn inspect(
        data: &Path,
        fixture_home: &Path,
        resources: &[NativeResource],
    ) -> Result<NativeFenceObservation, CoreError> {
        let root = root_for(fixture_home)?;
        check_root(&root, false)?;
        let mut keys = resources
            .iter()
            .map(NativeResource::key)
            .collect::<Result<Vec<_>, _>>()?;
        keys.sort_unstable();
        keys.dedup();
        if keys.is_empty() {
            return Ok(NativeFenceObservation::Unavailable);
        }
        let owner = owner_digest(data, false)?;
        let mut locks = Vec::new();
        for key in &keys {
            match OperationLock::shared_if_present(&root, &format!("{key}.lock")) {
                Ok(lock) => locks.extend(lock),
                Err(CoreError::PreflightBlocked { message, .. })
                    if message == "Another account operation is already running" =>
                {
                    return Ok(NativeFenceObservation::Busy)
                }
                Err(error) => return Err(error),
            }
        }
        let set = NativeLockSet {
            root,
            keys,
            owner,
            exclusive: false,
            _locks: locks,
        };
        let mut present = 0;
        for key in &set.keys {
            let path = set.fence_path(key);
            // Fence files contain only bounded private coordination metadata,
            // never the transaction journal or provider credential payload.
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if !meta.is_file() || meta.len() > 512 {
                    return Ok(NativeFenceObservation::Unavailable);
                }
            }
            let Some(fence) = read_fence(&path)? else {
                continue;
            };
            if set.owner.as_deref() != Some(fence.owner.as_str()) {
                return Ok(NativeFenceObservation::Foreign);
            }
            if fence != set.expected_fence(&set.keys)? {
                return Ok(NativeFenceObservation::ScopeMismatch);
            }
            present += 1;
        }
        Ok(if present == 0 {
            NativeFenceObservation::Clear
        } else {
            let total = u32::try_from(set.keys.len())
                .map_err(|_| CoreError::Internal("Invalid native scope size".into()))?;
            let generation = if present == total {
                Some(set.review_scope_generation()?.ok_or_else(|| {
                    CoreError::blocked("The pending native markers changed during inspection")
                })?)
            } else {
                None
            };
            NativeFenceObservation::Owned {
                present,
                total,
                generation,
            }
        })
    }
    inspect(data, fixture_home, resources).unwrap_or(NativeFenceObservation::Unavailable)
}

/// Keeps the independent native-resource lock(s) in addition to the caller's
/// legacy data-dir/slot lock. Acquired in stable key order, nonblocking; never
/// acquire the same resource recursively inside a guarded provider operation.
/// A fence is explicitly persisted before a journalled external mutation, and
/// ONLY cleared after the owning journal's successful completion or recovery.
pub(crate) struct NativeLockSet {
    root: PathBuf,
    keys: Vec<String>,
    owner: Option<String>,
    exclusive: bool,
    _locks: Vec<OperationLock>,
}

impl NativeLockSet {
    pub(crate) fn acquire(
        data: &Path,
        fixture_home: &Path,
        resources: &[NativeResource],
    ) -> Result<Self, CoreError> {
        Self::open(data, fixture_home, resources, true)
    }

    /// No file or directory creation for advisory reads. If an earlier
    /// managed writer exists, retain shared locks for the read. A first-ever
    /// writer may race a previously absent lock, so actionable mutations must
    /// still check under the exclusive lock; this is not a CAS for bare reads.
    pub(crate) fn observe(
        data: &Path,
        fixture_home: &Path,
        resources: &[NativeResource],
    ) -> Result<Self, CoreError> {
        Self::open(data, fixture_home, resources, false)
    }

    fn open(
        data: &Path,
        fixture_home: &Path,
        resources: &[NativeResource],
        exclusive: bool,
    ) -> Result<Self, CoreError> {
        let root = root_for(fixture_home)?;
        check_root(&root, exclusive)?;
        let mut keys = resources
            .iter()
            .map(NativeResource::key)
            .collect::<Result<Vec<_>, _>>()?;
        keys.sort_unstable();
        keys.dedup();
        if keys.is_empty() {
            return Err(CoreError::blocked(
                "Native resource scope could not be confirmed",
            ));
        }
        // Resolve/create the local directory identity using one atomic
        // no-replace publication, before acquiring the independent resource set.
        let owner = owner_digest(data, exclusive)?;
        let mut locks = Vec::new();
        for key in &keys {
            let name = format!("{key}.lock");
            let lock = if exclusive {
                Some(OperationLock::at(&root, &name)?)
            } else {
                OperationLock::shared_if_present(&root, &name)?
            };
            locks.extend(lock);
        }
        let result = Self {
            root,
            keys,
            owner,
            exclusive,
            _locks: locks,
        };
        result.check_fences()?;
        Ok(result)
    }

    fn fence_path(&self, key: &str) -> PathBuf {
        self.root.join(format!("{key}.pending.json"))
    }

    fn check_fences(&self) -> Result<(), CoreError> {
        for key in &self.keys {
            if read_fence(&self.fence_path(key))?
                .is_some_and(|fence| self.owner.as_deref() != Some(fence.owner.as_str()))
            {
                return Err(CoreError::RecoveryRequired(
                    "Another LoginFerry data directory owns a pending operation on this native resource. Recover or inspect it from the original data directory before using this profile; the pending evidence was preserved.".into()
                ));
            }
        }
        Ok(())
    }

    /// An owned fence is admitted only to the explicit recovery path, not
    /// another normal mutation (even if the crash preceded journal creation).
    pub(crate) fn has_pending(&self) -> Result<bool, CoreError> {
        self.check_fences()?;
        for key in &self.keys {
            if read_fence(&self.fence_path(key))?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn require_clear(&self) -> Result<(), CoreError> {
        if self.has_pending()? {
            return Err(CoreError::RecoveryRequired(
                "A pending native operation requires recovery from this LoginFerry data directory before another write.".into()
            ));
        }
        Ok(())
    }

    fn held_key(&self, resource: &NativeResource) -> Result<String, CoreError> {
        let key = resource.key()?;
        if self.keys.binary_search(&key).is_err() {
            return Err(CoreError::blocked(
                "Native resource is not held by this operation",
            ));
        }
        Ok(key)
    }

    fn expected_fence(&self, keys: &[String]) -> Result<Fence, CoreError> {
        // Keys already sorted and deduplicated when the lock set was taken.
        // A one-resource subset is naturally ordered too.
        let mut digest = Sha256::new();
        digest.update(b"native-transaction-scope-v1\0");
        for key in keys {
            digest.update(key.as_bytes());
        }
        Ok(Fence {
            version: FENCE_VERSION,
            owner: self.owner.clone().ok_or_else(|| {
                CoreError::RecoveryRequired(
                    "Native pending-operation owner has not been established".into(),
                )
            })?,
            scope: format!("{:x}", digest.finalize()),
        })
    }

    fn check_scope(&self, keys: &[String]) -> Result<Fence, CoreError> {
        self.check_fences()?;
        let expected = self.expected_fence(keys)?;
        for key in keys {
            if read_fence(&self.fence_path(key))?.is_some_and(|fence| fence != expected) {
                return Err(CoreError::RecoveryRequired(
                    "The native resource scope changed since the pending operation. Restore the original native paths and storage mode before recovering; pending evidence was preserved.".into(),
                ));
            }
        }
        Ok(expected)
    }

    /// Validate the exact originally fenced set *before* recovery mutates native
    /// resources. An absent fence is a historical journal and must still be
    /// independently verified by the existing provider recovery contract.
    pub(crate) fn require_recovery_scope(&self) -> Result<(), CoreError> {
        self.check_scope(&self.keys).map(|_| ())
    }

    pub(crate) fn require_recovery_scope_for(
        &self,
        resource: &NativeResource,
    ) -> Result<(), CoreError> {
        self.check_scope(&[self.held_key(resource)?]).map(|_| ())
    }

    /// The complete original scope's actual marker generations. Called while
    /// retaining this exact shared/exclusive native lock set. Nothing is
    /// created or cleared, and partial/missing original scope is not proof.
    pub(crate) fn review_scope_generation(&self) -> Result<Option<[u8; 32]>, CoreError> {
        let expected = self.expected_fence(&self.keys)?;
        let mut digest = Sha256::new();
        digest.update(b"LoginFerry.native-fence-review.v1\0");
        digest.update(expected.owner.as_bytes());
        digest.update(expected.scope.as_bytes());
        for key in &self.keys {
            let path = self.fence_path(key);
            let Some(before) = marker_version(&path)? else {
                return Ok(None);
            };
            let Some(fence) = read_fence(&path)? else {
                return Ok(None);
            };
            if fence != expected || marker_version(&path)? != Some(before) {
                return Err(CoreError::RecoveryRequired(
                    "The original native pending-operation markers changed during recovery review"
                        .into(),
                ));
            }
            digest.update(key.as_bytes());
            digest.update(before);
        }
        Ok(Some(digest.finalize().into()))
    }

    fn mark_keys(&self, keys: &[String]) -> Result<(), CoreError> {
        if !self.exclusive {
            return Err(CoreError::blocked(
                "Native pending operation requires an exclusive lock",
            ));
        }
        let fence = self.check_scope(keys)?;
        let bytes = vault::encode_json(&fence)?;
        for key in keys {
            vault::atomic_write(&self.fence_path(key), &bytes)?;
        }
        Ok(())
    }

    pub(crate) fn mark_pending(&self) -> Result<(), CoreError> {
        self.mark_keys(&self.keys)
    }

    /// A set may also contain a read-only topology resource. A journal only
    /// fences the actual mutated resource(s), not advisory related locks.
    pub(crate) fn mark_pending_for(&self, resource: &NativeResource) -> Result<(), CoreError> {
        self.mark_keys(&[self.held_key(resource)?])
    }

    fn clear_keys(&self, keys: &[String]) -> Result<(), CoreError> {
        if !self.exclusive {
            return Err(CoreError::blocked(
                "Native pending operation requires an exclusive lock",
            ));
        }
        self.check_scope(keys)?;
        for key in keys {
            let path = self.fence_path(key);
            if read_fence(&path)?.is_some() {
                vault::remove_file(&path)?;
            }
        }
        Ok(())
    }

    /// The caller must have verified its own journal is clear, including
    /// successful recovery (or no journal after a pre-journal interruption).
    /// Never clear a foreign or malformed pending fence.
    pub(crate) fn clear_pending(&self) -> Result<(), CoreError> {
        self.clear_keys(&self.keys)
    }

    pub(crate) fn clear_pending_for(&self, resource: &NativeResource) -> Result<(), CoreError> {
        self.clear_keys(&[self.held_key(resource)?])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const PROBE: &str = "LOGIN_FERRY_NATIVE_RESOURCE_PROBE";

    #[test]
    fn fixture_process_attempts_native_resource() {
        let Some(fixture) = std::env::var_os(PROBE) else {
            return;
        };
        let fixture = PathBuf::from(fixture);
        let resource = NativeResource::directory(&fixture.join("native")).unwrap();
        let data = fixture.join("other-data");
        let result = NativeLockSet::acquire(&data, &fixture, &[resource]);
        match std::env::var("LOGIN_FERRY_NATIVE_RESOURCE_EXPECT").as_deref() {
            Ok("busy") => assert!(
                result.is_err(),
                "cross-process writer acquired held native resource"
            ),
            Ok("foreign") => assert!(matches!(result, Err(CoreError::RecoveryRequired(_)))),
            Ok("clear") => assert!(result.is_ok()),
            _ => panic!("invalid synthetic probe expectation"),
        }
    }

    fn probe(fixture: &Path, expect: &str) {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "native_lock::tests::fixture_process_attempts_native_resource",
                "--test-threads=1",
            ])
            .env(PROBE, fixture)
            .env("LOGIN_FERRY_NATIVE_RESOURCE_EXPECT", expect)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&result.stdout);
        assert!(
            result.status.success() && stdout.contains("1 passed"),
            "{} {}",
            stdout,
            String::from_utf8_lossy(&result.stderr)
        );
    }

    #[test]
    fn native_lock_is_cross_process_cross_data_and_pending_fence_survives_guard() {
        let root = tempfile::tempdir().unwrap();
        let native = NativeResource::directory(&root.path().join("native")).unwrap();
        let first = root.path().join("first-data");
        let other = NativeResource::directory(&root.path().join("different-native")).unwrap();
        // Read-only before the first writer creates no directory.
        let read =
            NativeLockSet::observe(&first, root.path(), std::slice::from_ref(&native)).unwrap();
        assert!(!root_for(root.path()).unwrap().exists());
        drop(read);
        let guard =
            NativeLockSet::acquire(&first, root.path(), std::slice::from_ref(&native)).unwrap();
        probe(root.path(), "busy");
        assert!(
            NativeLockSet::acquire(&root.path().join("other-data"), root.path(), &[other]).is_ok()
        );
        guard.mark_pending().unwrap();
        drop(guard);
        // Simulates a process dying without clearing the durable journal fence.
        probe(root.path(), "foreign");
        let recovery = NativeLockSet::acquire(&first, root.path(), &[native]).unwrap();
        assert!(recovery.require_clear().is_err());
        recovery.clear_pending().unwrap();
        assert!(recovery.require_clear().is_ok());
        drop(recovery);
        probe(root.path(), "clear");
    }
    #[test]
    fn chosen_resource_fence_does_not_poison_related_topology() {
        let root = tempfile::tempdir().unwrap();
        let home = NativeResource::directory(&root.path().join("home")).unwrap();
        let topology = NativeResource::directory(&root.path().join("slots")).unwrap();
        let data = root.path().join("data");
        let other_data = root.path().join("other-data");
        let guard =
            NativeLockSet::acquire(&data, root.path(), &[home.clone(), topology.clone()]).unwrap();
        guard.mark_pending_for(&home).unwrap();
        let unrelated = NativeResource::directory(&root.path().join("unrelated")).unwrap();
        assert!(guard.mark_pending_for(&unrelated).is_err());
        drop(guard);
        // A read-only registry resource is not owned by the pending home.
        assert!(NativeLockSet::acquire(&other_data, root.path(), &[topology]).is_ok());
        assert!(matches!(
            NativeLockSet::acquire(&other_data, root.path(), std::slice::from_ref(&home)),
            Err(CoreError::RecoveryRequired(_))
        ));
        let recovery =
            NativeLockSet::acquire(&data, root.path(), std::slice::from_ref(&home)).unwrap();
        recovery.clear_pending_for(&home).unwrap();
        drop(recovery);
        assert!(NativeLockSet::acquire(&other_data, root.path(), &[home]).is_ok());
    }

    #[test]
    fn resource_key_is_stable_across_directory_creation() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("native-slot");
        let before = NativeResource::directory(&path).unwrap().key().unwrap();
        fs::create_dir(&path).unwrap();
        assert_eq!(
            before,
            NativeResource::directory(&path).unwrap().key().unwrap()
        );
        #[cfg(windows)]
        {
            let other_spelling = root.path().join("NATIVE-SLOT");
            assert_eq!(
                before,
                NativeResource::directory(&other_spelling)
                    .unwrap()
                    .key()
                    .unwrap()
            );
            let link = root.path().join("mounted");
            crate::vault::junction(&link, &path);
            assert_eq!(
                before,
                NativeResource::directory(&link).unwrap().key().unwrap()
            );
        }
    }
    #[test]
    fn recovery_cannot_reinterpret_owned_fence_as_a_different_resource_scope() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let principal = NativeResource::Principal("fixture-stable-service");
        let original = NativeResource::directory(&root.path().join("original")).unwrap();
        let moved = NativeResource::directory(&root.path().join("changed")).unwrap();
        let old_scope = [principal.clone(), original];
        let guard = NativeLockSet::acquire(&data, root.path(), &old_scope).unwrap();
        guard.mark_pending().unwrap();
        drop(guard);
        // Same owner, overlapping stable OS resource but a different native
        // path set (e.g. changed HOME/APPDATA). Recovery must reject before IO.
        let wrong = NativeLockSet::acquire(&data, root.path(), &[principal, moved]).unwrap();
        assert!(matches!(
            wrong.require_recovery_scope(),
            Err(CoreError::RecoveryRequired(_))
        ));
        assert!(wrong.clear_pending().is_err());
        assert!(wrong.mark_pending().is_err());
        drop(wrong);
        let recovery = NativeLockSet::acquire(&data, root.path(), &old_scope).unwrap();
        recovery.require_recovery_scope().unwrap();
        recovery.clear_pending().unwrap();
    }
    #[test]
    fn owner_is_distinct_directory_object_even_if_marker_is_copied() {
        let root = tempfile::tempdir().unwrap();
        let first = root.path().join("Straße");
        let second = root.path().join("STRASSE");
        let resource = NativeResource::directory(&root.path().join("native")).unwrap();
        let held =
            NativeLockSet::acquire(&first, root.path(), std::slice::from_ref(&resource)).unwrap();
        held.mark_pending().unwrap();
        drop(held);
        // Two different directory objects even where a Unicode uppercase
        // transform would collapse their different names.
        fs::create_dir(&second).unwrap();
        fs::create_dir(second.join(OWNER_DIR)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(second.join(OWNER_DIR), fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::copy(
            first.join(OWNER_DIR).join(OWNER_ID),
            second.join(OWNER_DIR).join(OWNER_ID),
        )
        .unwrap();
        assert_ne!(
            owner_digest(&first, false).unwrap(),
            owner_digest(&second, false).unwrap()
        );
        assert!(matches!(
            NativeLockSet::acquire(&second, root.path(), std::slice::from_ref(&resource)),
            Err(CoreError::RecoveryRequired(_))
        ));
        let original = NativeLockSet::acquire(&first, root.path(), &[resource]).unwrap();
        original.clear_pending().unwrap();
    }
    #[test]
    fn first_use_independent_slots_share_one_owner_without_spurious_busy() {
        for _ in 0..4 {
            let root = tempfile::tempdir().unwrap();
            let data = root.path().join("fresh-data");
            let first = NativeResource::directory(&root.path().join("one")).unwrap();
            let second = NativeResource::directory(&root.path().join("two")).unwrap();
            let start = std::sync::Barrier::new(2);
            let owners = std::thread::scope(|scope| {
                let left = scope.spawn(|| {
                    start.wait();
                    NativeLockSet::acquire(&data, root.path(), &[first])
                        .unwrap()
                        .owner
                });
                let right = scope.spawn(|| {
                    start.wait();
                    NativeLockSet::acquire(&data, root.path(), &[second])
                        .unwrap()
                        .owner
                });
                (left.join().unwrap(), right.join().unwrap())
            });
            assert!(owners.0.is_some());
            assert_eq!(owners.0, owners.1);
        }
    }
}
