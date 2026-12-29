use super::removed::directory_id;
use super::*;

/// An admitted home remains the publication authority even if its path can
/// be renamed. Windows pins all canonical ancestors; Unix creates directly
/// beneath the retained directory descriptor, never under a redirected path.
pub(super) struct RetainedHome {
    #[cfg(unix)]
    file: fs::File,
    #[cfg(unix)]
    id: String,
    #[cfg(windows)]
    chain: Vec<(PathBuf, fs::File, String)>,
}
impl RetainedHome {
    #[cfg(unix)]
    pub(super) fn open(home: &Path) -> Result<Self, CoreError> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        reject_reparse_or_symlink(home)?;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(home)?;
        let meta = file.metadata()?;
        let id = format!("{}:{}:{}", meta.dev(), meta.ino(), meta.uid());
        if !meta.is_dir() || directory_id(home)? != id {
            return Err(CoreError::blocked(
                "Isolated directory changed before pinning",
            ));
        }
        Ok(Self { file, id })
    }
    #[cfg(windows)]
    pub(super) fn open(home: &Path) -> Result<Self, CoreError> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
            FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        let ancestors = home
            .ancestors()
            .filter(|p| p.has_root())
            .collect::<Vec<_>>();
        let mut chain = Vec::with_capacity(ancestors.len());
        for path in ancestors.into_iter().rev() {
            reject_reparse_or_symlink(path)?;
            // No FILE_SHARE_DELETE: even ancestor renames cannot redirect the
            // authenticated home while this publication is in flight.
            // A metadata-only open does not participate in share conflicts;
            // actual list-directory access is necessary to deny delete sharing.
            let file = fs::OpenOptions::new()
                .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)?;
            let id = super::removed::windows_handle_id(&file, true)?;
            if directory_id(path)? != id {
                return Err(CoreError::blocked(
                    "Isolated directory changed before pinning",
                ));
            }
            chain.push((path.to_owned(), file, id));
        }
        if chain.last().is_none_or(|(path, _, _)| path != home) {
            return Err(CoreError::blocked("Could not pin isolated directory"));
        }
        Ok(Self { chain })
    }
    #[cfg(unix)]
    pub(super) fn verify(&self, home: &Path) -> Result<(), CoreError> {
        use std::os::unix::fs::MetadataExt;
        let meta = self.file.metadata()?;
        if !meta.is_dir()
            || format!("{}:{}:{}", meta.dev(), meta.ino(), meta.uid()) != self.id
            || directory_id(home)? != self.id
        {
            return Err(CoreError::blocked("Pinned isolated directory changed"));
        }
        Ok(())
    }
    #[cfg(windows)]
    pub(super) fn verify(&self, home: &Path) -> Result<(), CoreError> {
        if self.chain.last().is_none_or(|(path, _, _)| path != home) {
            return Err(CoreError::blocked("Pinned isolated directory changed"));
        }
        for (path, file, id) in &self.chain {
            if super::removed::windows_handle_id(file, true)? != *id || directory_id(path)? != *id {
                return Err(CoreError::blocked("Pinned isolated directory changed"));
            }
        }
        Ok(())
    }
    #[cfg(unix)]
    fn open_auth(&self, flags: i32) -> Result<fs::File, CoreError> {
        use std::os::fd::{AsRawFd, FromRawFd};
        // SAFETY: retained directory fd, fixed NUL-terminated relative name,
        // and correct mode argument for openat. No symlink traversal.
        let fd = unsafe {
            libc::openat(
                self.file.as_raw_fd(),
                c"auth.json".as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(unsafe { fs::File::from_raw_fd(fd) })
    }
    #[cfg(unix)]
    pub(super) fn publish(&self, _home: &Path, raw: &[u8]) -> Result<fs::File, CoreError> {
        let mut file = self.open_auth(libc::O_RDWR | libc::O_CREAT | libc::O_EXCL)?;
        file.write_all(raw)?;
        file.flush()?;
        file.sync_all()?;
        self.file.sync_all()?;
        Ok(file)
    }
    #[cfg(windows)]
    pub(super) fn publish(&self, home: &Path, raw: &[u8]) -> Result<fs::File, CoreError> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        };
        self.verify(home)?;
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(home.join("auth.json"))?;
        file.write_all(raw)?;
        file.flush()?;
        file.sync_all()?;
        Ok(file)
    }
    #[cfg(unix)]
    pub(super) fn verify_auth(
        &self,
        _home: &Path,
        original: &fs::File,
        expected: &[u8],
    ) -> Result<(), CoreError> {
        use std::os::unix::fs::MetadataExt;
        let current = self.open_auth(libc::O_RDONLY)?;
        let a = original.metadata()?;
        let b = current.metadata()?;
        if !b.is_file() || b.nlink() != 1 || a.dev() != b.dev() || a.ino() != b.ino() {
            return Err(CoreError::blocked("Published credential identity changed"));
        }
        verify_bytes(current, expected)
    }
    #[cfg(windows)]
    pub(super) fn verify_auth(
        &self,
        home: &Path,
        original: &fs::File,
        expected: &[u8],
    ) -> Result<(), CoreError> {
        self.verify(home)?;
        let path = home.join("auth.json");
        reject_reparse_or_symlink(&path)?;
        let current = fs::File::open(path)?;
        if super::removed::windows_handle_id(original, false)?
            != super::removed::windows_handle_id(&current, false)?
        {
            return Err(CoreError::blocked("Published credential identity changed"));
        }
        verify_bytes(current, expected)
    }
}
fn verify_bytes(file: fs::File, expected: &[u8]) -> Result<(), CoreError> {
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    file.take(expected.len() as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.as_slice() != expected {
        return Err(CoreError::blocked("Published credential content changed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use acct_protocol::CodexBackupItemReason as Reason;
    #[test]
    fn preserved_restore_cannot_publish_into_directory_replaced_after_check() {
        let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let home_root = temp.path().join("home");
        fs::create_dir(&home_root).unwrap();
        let paths = Paths::from_dirs(home_root, temp.path().join("data"), None, None);
        let slots = Headless::from_paths(&paths).unwrap();
        let home = slots.init_headless_dir("fixture").unwrap();
        let raw = crate::codex::tests::auth("fixture-subject", 1);
        atomic_write(&home.join("auth.json"), &raw).unwrap();
        slots.save("fixture").unwrap();
        fs::write(home.join("synthetic-session"), b"session").unwrap();
        slots.remove("fixture").unwrap();
        assert_eq!(
            slots.backup_restore_reason("fixture", &raw),
            Reason::RemovedSlotVerified
        );
        let moved = home.with_file_name("moved-fixture");
        let guard = slots.restore_registry_lock(&["fixture"]).unwrap();
        let result = slots.restore_missing_with_hook(
            &guard,
            "fixture",
            &raw,
            Reason::RemovedSlotVerified,
            || Ok(()),
            || {
                // Race precisely after verified directory/marker and immediately
                // before target creation. Windows must prevent rename; Unix fd
                // publication may reach only the old inode, never this new home.
                #[cfg(windows)]
                assert!(fs::rename(&home, &moved).is_err());
                #[cfg(unix)]
                {
                    fs::rename(&home, &moved)?;
                    fs::create_dir(&home)?;
                }
                Ok(())
            },
        );
        #[cfg(windows)]
        {
            assert!(result.is_ok());
            assert_eq!(fs::read(home.join("auth.json")).unwrap(), raw);
            assert_eq!(
                fs::read(home.join("synthetic-session")).unwrap(),
                b"session"
            );
            assert!(!moved.exists());
        }
        #[cfg(unix)]
        {
            assert!(matches!(result, Err(RestoreSlotFailure::Unconfirmed)));
            assert!(!home.join("auth.json").exists());
            assert!(!home.join(".acct-refresh.json").exists());
            assert_eq!(
                fs::read(moved.join("synthetic-session")).unwrap(),
                b"session"
            );
            assert_eq!(
                slots.backup_restore_reason("fixture", &raw),
                Reason::DirectoryUnverified
            );
        }
    }
}
