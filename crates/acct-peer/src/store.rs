//! Private single-user state. Use the shared path guard, bind Store handles
//! to their original directory/lock identities, and never delete a temp by
//! an uncertain path. OS file locks serialize cooperating processes.
use crate::{tls, Error, Result};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

const MAX_STATE: usize = 8 * 1024 * 1024;
type Identity = platform::Identity;

fn guarded(path: &Path) -> Result<Option<fs::Metadata>> {
    acct_path_guard::checked_metadata(path, None).map_err(|e| {
        if e.kind() == std::io::ErrorKind::InvalidInput {
            Error::PrivateStorage
        } else {
            e.into()
        }
    })
}
fn absolute(path: &Path) -> Result<PathBuf> {
    let path = std::path::absolute(path)?;
    if path.components().any(|c| c == Component::ParentDir) {
        return Err(Error::PrivateStorage);
    }
    Ok(path)
}

/// Bind a peer state root without exporting its filesystem spelling. For
/// an absent root resolve only its existing ancestor and append the exact
/// absent components; this keeps explicit initialization in the same scope.
fn scope_id(path: &Path) -> String {
    let mut bytes = b"loginferry-peer-store-scope-v1\0".to_vec();
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        bytes.extend_from_slice(path.as_os_str().as_bytes());
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        for unit in path.as_os_str().encode_wide() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
    }
    tls::digest(&bytes)
}

#[derive(Clone)]
pub(crate) struct Store {
    original: PathBuf,
    root: PathBuf,
    ancestors: Arc<Vec<(PathBuf, Identity)>>,
    locks: Arc<Mutex<BTreeMap<PathBuf, Identity>>>,
}
impl Store {
    pub fn create(root: &Path) -> Result<Self> {
        let path = absolute(root)?;
        if guarded(&path)?.is_none() {
            Self::create_exclusive(&path, None)
        } else {
            Self::open(&path)
        }
    }
    /// Create only an absent, reviewed root. Never fall back to an existing
    /// root, and check canonical spelling before directory creation and
    /// again before allowing an identity to be persisted.
    pub fn create_exclusive_exact(root: &Path, expected_scope: &str) -> Result<Self> {
        Self::create_exclusive(root, Some(expected_scope))
    }

    fn create_exclusive(root: &Path, expected_scope: Option<&str>) -> Result<Self> {
        let path = absolute(root)?;
        if guarded(&path)?.is_some() {
            return Err(Error::AlreadyInitialized);
        }
        let parent = path.parent().ok_or(Error::PrivateStorage)?;
        let canonical_parent = parent.canonicalize()?;
        guarded(&canonical_parent)?.ok_or(Error::PrivateStorage)?;
        let parent_id = platform::path_identity(&canonical_parent, true)?;
        if let Some(expected) = expected_scope {
            let reviewed = canonical_parent.join(path.file_name().ok_or(Error::PrivateStorage)?);
            if scope_id(&reviewed) != expected {
                return Err(Error::Unauthorized);
            }
        }
        // CreateDirectoryW / nonrecursive DirBuilder::create never opens or
        // changes a pre-existing directory.
        platform::create_dir(&path)?;
        if parent.canonicalize()? != canonical_parent
            || platform::path_identity(&canonical_parent, true)? != parent_id
        {
            return Err(Error::PrivateStorage);
        }
        let store = Self::open(&path)?;
        if let Some(expected) = expected_scope {
            if store.scope_id()? != expected {
                return Err(Error::Unauthorized);
            }
        }
        Ok(store)
    }
    pub fn open(root: &Path) -> Result<Self> {
        let original = absolute(root)?;
        // Check ORIGINAL spelling before resolving an allowed OS base. A
        // canonical path alone would hide parent symlinks/junctions.
        if guarded(&original)?.is_none() {
            return Err(Error::NotInitialized);
        }
        platform::check(&original, true)?;
        let root = original.canonicalize()?;
        guarded(&root)?.ok_or(Error::PrivateStorage)?;
        platform::check(&root, true)?;
        let mut ancestors = Vec::new();
        for parent in root.ancestors() {
            ancestors.push((parent.to_owned(), platform::path_identity(parent, true)?));
        }
        let store = Self {
            original,
            root,
            ancestors: Arc::new(ancestors),
            locks: Arc::new(Mutex::new(BTreeMap::new())),
        };
        store.verify()?;
        Ok(store)
    }
    pub fn scope_id(&self) -> Result<String> {
        self.verify()?;
        Ok(scope_id(&self.root))
    }

    pub fn absent_scope_id(root: &Path) -> Result<String> {
        let original = absolute(root)?;
        if guarded(&original)?.is_some() {
            return Err(Error::Busy);
        }
        let mut ancestor = original.as_path();
        let mut suffix = Vec::new();
        loop {
            match guarded(ancestor)? {
                Some(meta) if meta.is_dir() => break,
                Some(_) => return Err(Error::PrivateStorage),
                None => {
                    suffix.push(ancestor.file_name().ok_or(Error::PrivateStorage)?);
                    ancestor = ancestor.parent().ok_or(Error::PrivateStorage)?;
                }
            }
        }
        let canonical = ancestor.canonicalize()?;
        if !guarded(&canonical)?.is_some_and(|meta| meta.is_dir()) {
            return Err(Error::PrivateStorage);
        }
        let identity = platform::path_identity(&canonical, true)?;
        let mut resolved = canonical.clone();
        for name in suffix.into_iter().rev() {
            resolved.push(name);
        }
        if ancestor.canonicalize()? != canonical
            || platform::path_identity(&canonical, true)? != identity
            || guarded(&original)?.is_some()
        {
            return Err(Error::Busy);
        }
        Ok(scope_id(&resolved))
    }

    /// Revalidate the exact resolved root and every existing ancestor, not
    /// merely that a different directory at the same name has a private ACL.
    fn verify(&self) -> Result<()> {
        guarded(&self.original)?.ok_or(Error::PrivateStorage)?;
        guarded(&self.root)?.ok_or(Error::PrivateStorage)?;
        if self.original.canonicalize()? != self.root {
            return Err(Error::PrivateStorage);
        }
        platform::check(&self.root, true)?;
        for (path, id) in self.ancestors.iter() {
            if platform::path_identity(path, true)? != *id {
                return Err(Error::PrivateStorage);
            }
        }
        // A Store clone cannot continue using a previously observed lock
        // pathname after the original lock object is replaced.
        let observed = self.locks.lock().map_err(|_| Error::PrivateStorage)?;
        for (path, id) in observed.iter() {
            if self.leaf(path)? != Some(*id) {
                return Err(Error::PrivateStorage);
            }
        }
        Ok(())
    }
    fn leaf(&self, path: &Path) -> Result<Option<Identity>> {
        if path.parent() != Some(self.root.as_path()) {
            return Err(Error::PrivateStorage);
        }
        if guarded(path)?.is_none() {
            return Ok(None);
        }
        platform::check(path, false)?;
        Ok(Some(platform::path_identity(path, false)?))
    }
    fn verify_file(&self, path: &Path, file: &File) -> Result<Identity> {
        self.verify()?;
        let id = platform::file_identity(file, false)?;
        if self.leaf(path)? != Some(id) {
            return Err(Error::PrivateStorage);
        }
        Ok(id)
    }
    pub fn state_lock(&self) -> Result<File> {
        let until = std::time::Instant::now() + std::time::Duration::from_millis(500);
        loop {
            match self.lock("state.lock") {
                Err(Error::Busy) if std::time::Instant::now() < until => {
                    std::thread::sleep(std::time::Duration::from_millis(10))
                }
                result => return result,
            }
        }
    }
    pub fn lock(&self, name: &str) -> Result<File> {
        self.verify()?;
        if !matches!(name, "state.lock" | "run.lock") {
            return Err(Error::PrivateStorage);
        }
        let path = self.root.join(name);
        let mut options = OpenOptions::new();
        options.write(true).read(true).create_new(true);
        platform::guard_options(&mut options, true);
        let file = match options.open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                self.leaf(&path)?.ok_or(Error::PrivateStorage)?;
                let mut existing = OpenOptions::new();
                existing.read(true).write(true);
                platform::guard_options(&mut existing, true);
                existing.open(&path)?
            }
            Err(e) => return Err(e.into()),
        };
        let id = self.verify_file(&path, &file)?;
        {
            let mut known = self.locks.lock().map_err(|_| Error::PrivateStorage)?;
            if known.get(&path).is_some_and(|old| *old != id) {
                return Err(Error::PrivateStorage);
            }
            known.insert(path.clone(), id);
        }
        match file.try_lock() {
            Ok(()) => {
                self.verify_file(&path, &file)?;
                Ok(file)
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                self.verify_file(&path, &file)?;
                Err(Error::Busy)
            }
            Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
        }
    }
    pub fn load<T: DeserializeOwned>(&self) -> Result<Option<T>> {
        self.verify()?;
        let path = self.root.join("state");
        let Some(expected) = self.leaf(&path)? else {
            return Ok(None);
        };
        let mut options = OpenOptions::new();
        options.read(true);
        platform::guard_options(&mut options, false);
        let file = options.open(&path)?;
        if self.verify_file(&path, &file)? != expected {
            return Err(Error::PrivateStorage);
        }
        let mut encoded = Zeroizing::new(Vec::new());
        (&file)
            .take(MAX_STATE as u64 + 1)
            .read_to_end(&mut encoded)?;
        if encoded.len() > MAX_STATE {
            return Err(Error::State);
        }
        if self.verify_file(&path, &file)? != expected {
            return Err(Error::PrivateStorage);
        }
        let plain = platform::decrypt(&encoded)?;
        serde_json::from_slice(&plain)
            .map(Some)
            .map_err(|_| Error::State)
    }
    pub fn save<T: Serialize>(&self, value: &T) -> Result<()> {
        self.verify()?;
        let path = self.root.join("state");
        let target_id = self.leaf(&path)?;
        let plain = Zeroizing::new(serde_json::to_vec(value).map_err(|_| Error::State)?);
        if plain.len() > MAX_STATE - 4096 {
            return Err(Error::State);
        }
        let data = platform::encrypt(&plain)?;
        if data.len() > MAX_STATE {
            return Err(Error::State);
        }
        let mut tmp = tempfile::NamedTempFile::new_in(&self.root)?;
        // From this point, even on validation/write failure, never allow a
        // pathname-based destructor to unlink a replacement object.
        tmp.disable_cleanup(true);
        let temp_path = tmp.path().to_owned();
        let temp_id = self
            .verify_file(&temp_path, tmp.as_file())
            .map_err(|_| Error::StateRetained)?;
        tmp.write_all(&data)
            .and_then(|_| tmp.flush())
            .and_then(|_| tmp.as_file().sync_all())
            .map_err(|_| Error::StateRetained)?;
        let check = || -> Result<()> {
            self.verify()?;
            if self.leaf(&path)? != target_id || self.leaf(&temp_path)? != Some(temp_id) {
                return Err(Error::PrivateStorage);
            }
            Ok(())
        };
        #[cfg(windows)]
        {
            use acct_path_guard::{retry_atomic_replace, AtomicTempCleanup};
            let proof = AtomicTempCleanup::capture(&path, &temp_path, tmp.as_file());
            let mut tmp = Some(tmp);
            if let Err(failure) = retry_atomic_replace(&path, &temp_path, check, || {
                match tmp.take().expect("same synced temp").persist(&path) {
                    Ok(_) => Ok(()),
                    Err(mut err) => {
                        err.file.disable_cleanup(true);
                        tmp = Some(err.file);
                        Err(err.error)
                    }
                }
            }) {
                // Shared helper permits cleanup only of the original object
                // by its open handle with unchanged evidence.
                let cleaned = failure.cleanup_allowed
                    && proof.zip(tmp.as_ref()).is_some_and(|(proof, file)| {
                        proof.cleanup(&path, &temp_path, file.as_file(), || check().is_ok())
                    });
                return Err(if cleaned {
                    failure.error
                } else {
                    Error::StateRetained
                });
            }
        }
        #[cfg(not(windows))]
        {
            check().map_err(|_| Error::StateRetained)?;
            if let Err(mut err) = tmp.persist(&path) {
                err.file.disable_cleanup(true);
                return Err(Error::StateRetained);
            }
        }
        self.verify().map_err(|_| Error::StateRetained)?;
        if self.leaf(&path).map_err(|_| Error::StateRetained)? != Some(temp_id) {
            return Err(Error::StateRetained);
        }
        #[cfg(unix)]
        {
            // Recheck the opened directory object before flushing its entry.
            let root = platform::open_identity(&self.root, true)?;
            if platform::file_identity(&root, true)? != self.ancestors[0].1 {
                return Err(Error::StateRetained);
            }
            root.sync_all().map_err(|_| Error::StateRetained)?;
        }
        Ok(())
    }
}

/// A dedicated user-private directory for an explicitly scoped temporary
/// transport trace. No state, key, or lock files are created. This object
/// binds the original directory and ancestors across a session; it never
/// deletes or recursively cleans an uncertain path.
pub struct PrivateTraceDir {
    store: Store,
}
impl PrivateTraceDir {
    pub fn create(path: &Path) -> Result<Self> {
        Ok(Self {
            store: Store::create_exclusive(path, None)?,
        })
    }
    pub fn check(&self) -> Result<()> {
        self.store.verify()
    }
    fn checked_child(&self, path: &Path) -> Result<PathBuf> {
        self.check()?;
        let path = absolute(path)?;
        if path.parent() != Some(self.store.original.as_path())
            && path.parent() != Some(self.store.root.as_path())
        {
            return Err(Error::PrivateStorage);
        }
        guarded(&path)?.ok_or(Error::PrivateStorage)?;
        let canonical = self
            .store
            .root
            .join(path.file_name().ok_or(Error::PrivateStorage)?);
        self.store.leaf(&canonical)?.ok_or(Error::PrivateStorage)?;
        self.check()?;
        Ok(canonical)
    }
    /// Compare the retained open trace file object's identity to the checked
    /// child path. The owner can fail closed if either was replaced.
    pub fn check_file(&self, path: &Path, file: &File) -> Result<()> {
        let path = self.checked_child(path)?;
        self.store.verify_file(&path, file).map(|_| ())
    }
}
/// Exclusively create an empty private trace directory, without peer state.
pub fn create_private_trace_dir(path: &Path) -> Result<()> {
    PrivateTraceDir::create(path).map(|_| ())
}
/// Confirm current directory protection. Use the retained PrivateTraceDir
/// object if the original identity must be maintained across operations.
pub fn check_private_trace_dir(path: &Path) -> Result<()> {
    Store::open(path).map(|_| ())
}
/// Confirm a regular private trace file that is a direct child of a private
/// directory. This is a current-path check, not an assertion of prior identity.
pub fn check_private_trace_file(path: &Path) -> Result<()> {
    let path = absolute(path)?;
    let parent = path.parent().ok_or(Error::PrivateStorage)?;
    PrivateTraceDir {
        store: Store::open(parent)?,
    }
    .checked_child(&path)
    .map(|_| ())
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    pub type Identity = (u64, u64);
    pub fn create_dir(path: &Path) -> Result<()> {
        fs::DirBuilder::new().mode(0o700).create(path)?;
        Ok(())
    }
    pub fn check(path: &Path, directory: bool) -> Result<()> {
        let m = fs::symlink_metadata(path)?;
        let euid = unsafe { libc::geteuid() };
        if acct_path_guard::is_indirect(&m)
            || m.is_dir() != directory
            || (!directory && (!m.is_file() || m.nlink() != 1))
            || m.uid() != euid
            || m.mode() & 0o077 != 0
        {
            return Err(Error::PrivateStorage);
        }
        Ok(())
    }
    pub fn guard_options(options: &mut OpenOptions, _lock: bool) {
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    pub fn open_identity(path: &Path, directory: bool) -> Result<File> {
        let mut options = OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | if directory { libc::O_DIRECTORY } else { 0 });
        Ok(options.open(path)?)
    }
    pub fn file_identity(file: &File, directory: bool) -> Result<Identity> {
        let m = file.metadata()?;
        if acct_path_guard::is_indirect(&m)
            || m.is_dir() != directory
            || (!directory && (!m.is_file() || m.nlink() != 1))
        {
            return Err(Error::PrivateStorage);
        }
        Ok((m.dev(), m.ino()))
    }
    pub fn path_identity(path: &Path, directory: bool) -> Result<Identity> {
        file_identity(&open_identity(path, directory)?, directory)
    }
    pub fn encrypt(plain: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(plain.to_vec()))
    }
    pub fn decrypt(data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        encrypt(data)
    }
}

#[cfg(windows)]
#[path = "store_windows.rs"]
mod platform;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_private_trace_creation_and_file_check_never_create_peer_state() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("trace");
        let trace = PrivateTraceDir::create(&dir).unwrap();
        assert!(fs::read_dir(&dir).unwrap().next().is_none());
        assert!(matches!(
            create_private_trace_dir(&dir),
            Err(Error::AlreadyInitialized)
        ));
        check_private_trace_dir(&dir).unwrap();
        let log = dir.join("owned.log");
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        platform::guard_options(&mut options, false);
        let mut file = options.open(&log).unwrap();
        file.write_all(b"synthetic infrastructure event").unwrap();
        trace.check_file(&log, &file).unwrap();
        check_private_trace_file(&log).unwrap();
        drop(file);
        assert!(
            !dir.join("state").exists()
                && !dir.join("run.lock").exists()
                && !dir.join("state.lock").exists()
        );
        let moved = temp.path().join("old-trace");
        fs::rename(&dir, &moved).unwrap();
        create_private_trace_dir(&dir).unwrap();
        assert!(trace.check().is_err());
        let original = File::open(moved.join("owned.log")).unwrap();
        assert!(trace.check_file(&dir.join("owned.log"), &original).is_err());
        assert!(moved.join("owned.log").exists());
    }

    #[test]
    fn replaced_parent_cannot_be_adopted_even_with_new_private_directory_at_same_path() {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().join("parent");
        fs::create_dir(&parent).unwrap();
        let root = parent.join("peer");
        let old = Store::create(&root).unwrap();
        {
            let _lock = old.state_lock().unwrap();
            old.save(&"original-synthetic-state").unwrap();
        }
        let moved = temp.path().join("original-parent");
        fs::rename(&parent, &moved).unwrap();
        fs::create_dir(&parent).unwrap();
        let replacement = Store::create(&root).unwrap();
        {
            let _lock = replacement.state_lock().unwrap();
            replacement.save(&"replacement-synthetic-state").unwrap();
        }
        assert!(old.state_lock().is_err());
        assert!(old.save(&"must-not-overwrite").is_err());
        {
            let _lock = replacement.state_lock().unwrap();
            assert_eq!(
                replacement.load::<String>().unwrap().as_deref(),
                Some("replacement-synthetic-state")
            );
        }
        let original = Store::open(&moved.join("peer")).unwrap();
        let _lock = original.state_lock().unwrap();
        assert_eq!(
            original.load::<String>().unwrap().as_deref(),
            Some("original-synthetic-state")
        );
    }
    #[cfg(unix)]
    #[test]
    fn parent_symlink_is_rejected_before_canonicalization() {
        let temp = tempfile::tempdir().unwrap();
        let actual = temp.path().join("actual");
        fs::create_dir(&actual).unwrap();
        let store = Store::create(&actual.join("peer")).unwrap();
        let alias = temp.path().join("alias");
        std::os::unix::fs::symlink(&actual, &alias).unwrap();
        assert!(matches!(
            Store::open(&alias.join("peer")),
            Err(Error::PrivateStorage)
        ));
        assert!(matches!(
            Store::create(&alias.join("new")),
            Err(Error::PrivateStorage)
        ));
        assert!(!actual.join("new").exists());
        assert!(store.state_lock().is_ok());
    }
    #[cfg(windows)]
    #[test]
    fn failed_atomic_replace_preserves_target_and_recovers_only_after_sharing_guard_released() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("peer");
        let store = Store::create(&root).unwrap();
        let _lock = store.state_lock().unwrap();
        store.save(&"before").unwrap();
        let path = root.join("state");
        let original = fs::read(&path).unwrap();
        let blocker = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
            .unwrap();
        let start = std::time::Instant::now();
        assert!(matches!(
            store.save(&"after"),
            Err(Error::Io(_) | Error::StateRetained | Error::PrivateStorage)
        ));
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(fs::read(&path).unwrap(), original);
        drop(blocker);
        assert_eq!(store.load::<String>().unwrap().as_deref(), Some("before"));
        store.save(&"after").unwrap();
        assert_eq!(store.load::<String>().unwrap().as_deref(), Some("after"));
    }
}
