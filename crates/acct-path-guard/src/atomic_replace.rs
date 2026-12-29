//! A bounded retry for the Windows atomic-persist phase. Never delete the
//! destination, alter its permissions, or recreate an already-synced temp.
use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::Path,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    Storage::FileSystem::{
        FileBasicInfo, FileDispositionInfo, FileIdInfo, FileStandardInfo,
        GetFileInformationByHandleEx, ReOpenFile, SetFileInformationByHandle, DELETE,
        FILE_BASIC_INFO, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_INFO_BY_HANDLE_CLASS,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_STANDARD_INFO,
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Identity(u64, [u8; 16]);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Version {
    id: Identity,
    size: i64,
    created: i64,
    written: i64,
    changed: i64,
}
fn info<T: Default>(file: &File, class: FILE_INFO_BY_HANDLE_CLASS) -> io::Result<T> {
    let mut result = T::default();
    // SAFETY: the selected information class matches T at each call site; the
    // handle and writable result buffer live for the duration of this call.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            class,
            (&mut result as *mut T).cast(),
            std::mem::size_of::<T>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(result)
}
fn version(path: &Path, directory: bool) -> io::Result<Option<Version>> {
    // Attribute-only query; never read data or keep a handle open across a
    // replacement (MoveFileExW may refuse to replace an open destination).
    let file = match OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    version_of(&file, directory).map(Some)
}
fn version_of(file: &File, directory: bool) -> io::Result<Version> {
    let meta = file.metadata()?;
    if crate::is_indirect(&meta) || meta.is_dir() != directory || (!directory && !meta.is_file()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Atomic replacement target is not the expected regular file or directory",
        ));
    }
    let id: FILE_ID_INFO = info(file, FileIdInfo)?;
    let basic: FILE_BASIC_INFO = info(file, FileBasicInfo)?;
    let standard: FILE_STANDARD_INFO = info(file, FileStandardInfo)?;
    if standard.DeletePending
        || standard.Directory != directory
        || id.FileId.Identifier == [0; 16]
        || basic.ChangeTime <= 0
        || basic.CreationTime <= 0
        || basic.LastWriteTime <= 0
        || standard.EndOfFile < 0
    {
        return Err(io::Error::other(
            "Atomic replacement file version is unavailable",
        ));
    }
    Ok(Version {
        id: Identity(id.VolumeSerialNumber, id.FileId.Identifier),
        size: standard.EndOfFile,
        created: basic.CreationTime,
        written: basic.LastWriteTime,
        changed: basic.ChangeTime,
    })
}
#[derive(PartialEq, Eq)]
struct Evidence {
    parent: Identity,
    target: Option<Version>,
    // tempfile::persist updates the temporary file's attributes itself, which
    // may change its ChangeTime. Match the same source ID, size and last write.
    source: (Identity, i64, i64, i64),
}
fn evidence(target: &Path, source: &Path) -> io::Result<Evidence> {
    let parent = target
        .parent()
        .filter(|p| Some(*p) == source.parent())
        .ok_or_else(|| {
            io::Error::other("Atomic replacement requires a same-directory temporary file")
        })?;
    let parent = version(parent, true)?
        .ok_or_else(|| io::Error::other("Atomic replacement parent disappeared"))?;
    let source = version(source, false)?
        .ok_or_else(|| io::Error::other("Atomic replacement temporary file disappeared"))?;
    if parent.id.0 != source.id.0 {
        return Err(io::Error::other(
            "Atomic replacement requires the same volume",
        ));
    }
    Ok(Evidence {
        parent: parent.id,
        target: version(target, false)?,
        source: (source.id, source.size, source.created, source.written),
    })
}
/// Evidence for deleting only the original opened temp object after a
/// definitively failed persist. No path name is ever used to perform deletion.
pub struct AtomicTempCleanup(Evidence);
impl AtomicTempCleanup {
    pub fn capture(target: &Path, source: &Path, original: &File) -> Option<Self> {
        let proof = evidence(target, source).ok()?;
        let v = version_of(original, false).ok()?;
        (proof.source == (v.id, v.size, v.created, v.written)
            && proof.target.as_ref().is_none_or(|t| t.id != v.id))
        .then_some(Self(proof))
    }

    pub fn cleanup(
        self,
        target: &Path,
        source: &Path,
        original: &File,
        check: impl FnOnce() -> bool,
    ) -> bool {
        // SAFETY: ReOpenFile operates on our still-open original object, not
        // its name. The resulting owned File closes the new handle. Deny
        // competing DELETE access while checking evidence and marking it.
        let handle = unsafe {
            ReOpenFile(
                original.as_raw_handle(),
                DELETE | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                0,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return false;
        }
        let guard = unsafe { File::from_raw_handle(handle) };
        if !check() || evidence(target, source).ok().as_ref() != Some(&self.0) {
            return false;
        }
        let Ok(v) = version_of(&guard, false) else {
            return false;
        };
        if self.0.source != (v.id, v.size, v.created, v.written) {
            return false;
        }
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: the buffer matches FileDispositionInfo and remains valid
        // for the call. Deletion is bound to guard, not a reconstructed path.
        unsafe {
            SetFileInformationByHandle(
                guard.as_raw_handle(),
                FileDispositionInfo,
                (&disposition as *const FILE_DISPOSITION_INFO).cast(),
                std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
            ) != 0
        }
    }
}

/// On uncertain failure, the caller must not allow a tempfile's path-based
/// destructor to delete a new object at the old name.
#[derive(Debug)]
pub struct AtomicReplaceFailure<E> {
    pub error: E,
    pub cleanup_allowed: bool,
}
impl<E> AtomicReplaceFailure<E> {
    fn uncertain(error: E) -> Self {
        Self {
            error,
            cleanup_allowed: false,
        }
    }
    fn observed(error: E) -> Self {
        Self {
            error,
            cleanup_allowed: true,
        }
    }
}
pub const RETAINED_TEMP_HINT: &str = "Temporary data may remain in its original protected storage; verify the operation's current state and inspect it privately before retrying.";

fn retryable(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(5 | 32 | 33))
}
fn blocked(error: &io::Error, message: &str) -> io::Error {
    io::Error::new(
        error.kind(),
        format!(
            "{message} (Windows error {})",
            error.raw_os_error().unwrap_or_default()
        ),
    )
}

/// Retry only the caller's atomic persist operation, using its same synced
/// temp on each attempt. The caller must preserve ownership of that temp when
/// the persist fails and revalidate its original path restrictions via check.
/// This is not a kernel compare-and-set: an external writer may still race
/// the final metadata check and MoveFileExW just as on the initial attempt.
pub fn retry_atomic_replace<E: From<io::Error>>(
    target: &Path,
    source: &Path,
    mut check: impl FnMut() -> Result<(), E>,
    mut persist: impl FnMut() -> io::Result<()>,
) -> Result<(), AtomicReplaceFailure<E>> {
    check().map_err(AtomicReplaceFailure::uncertain)?;
    // Optional evidence: if a filesystem cannot provide a reliable version,
    // retain the old one-attempt behavior, never assume permission to retry.
    let initial = evidence(target, source).ok();
    let mut error = match persist() {
        Ok(()) => return Ok(()),
        Err(e) if retryable(&e) => e,
        Err(e) => {
            return Err(if initial.is_some() {
                AtomicReplaceFailure::observed(e.into())
            } else {
                AtomicReplaceFailure::uncertain(e.into())
            })
        }
    };
    let Some(initial) = initial else {
        return Err(AtomicReplaceFailure::uncertain(blocked(&error, "Atomic replacement failed; the original file version could not be verified for a safe retry. Check the current file before retrying the operation").into()));
    };
    for millis in [10, 25, 50, 100, 100] {
        std::thread::sleep(Duration::from_millis(millis));
        check().map_err(AtomicReplaceFailure::uncertain)?;
        if evidence(target, source).ok().as_ref() != Some(&initial) {
            return Err(AtomicReplaceFailure::uncertain(blocked(&error, "Atomic replacement stopped because the file, directory or temporary-file version changed or could not be verified. Refresh before retrying the operation").into()));
        }
        error = match persist() {
            Ok(()) => return Ok(()),
            Err(e) if retryable(&e) => e,
            Err(e) => return Err(AtomicReplaceFailure::observed(e.into())),
        };
    }
    Err(AtomicReplaceFailure::observed(blocked(&error, "Atomic replacement remained blocked. Check applications using the file and verify the operation's current state before retrying").into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        io::Write,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let name = format!(
                "acct-replace-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(name);
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn files(&self) -> (PathBuf, PathBuf) {
            let target = self.0.join("target.txt");
            let temp = self.0.join("synced.tmp");
            fs::write(&target, b"old synthetic bytes").unwrap();
            let mut file = File::create(&temp).unwrap();
            file.write_all(b"new synthetic bytes").unwrap();
            file.sync_all().unwrap();
            (target, temp)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            // Only this uniquely created test directory contains these fixtures.
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn validate(dir: &Path, target: &Path) -> io::Result<()> {
        crate::checked_metadata(target, Some(dir)).map(|_| ())
    }
    fn locked(target: &Path) -> File {
        OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(target)
            .unwrap()
    }

    #[test]
    fn retry_reuses_the_same_synced_file_after_the_destination_handle_closes() {
        let dir = TestDir::new();
        let (target, temp) = dir.files();
        let mut held = Some(locked(&target));
        let mut attempts = 0;
        retry_atomic_replace(
            &target,
            &temp,
            || validate(&dir.0, &target),
            || {
                attempts += 1;
                let result = fs::rename(&temp, &target);
                if attempts == 1 {
                    assert!(result.as_ref().is_err_and(retryable));
                    assert_eq!(fs::read(&target).unwrap(), b"old synthetic bytes");
                    drop(held.take());
                }
                result
            },
        )
        .unwrap();
        assert_eq!(attempts, 2);
        assert_eq!(fs::read(&target).unwrap(), b"new synthetic bytes");
        assert!(!temp.exists());
    }

    #[test]
    fn persistent_occupancy_respects_the_attempt_cap_and_keeps_the_original() {
        let dir = TestDir::new();
        let (target, temp) = dir.files();
        let held = locked(&target);
        let mut attempts = 0;
        let failure = retry_atomic_replace(
            &target,
            &temp,
            || validate(&dir.0, &target),
            || {
                attempts += 1;
                fs::rename(&temp, &target)
            },
        )
        .unwrap_err();
        assert_eq!(attempts, 6);
        assert!(failure.cleanup_allowed);
        assert!(failure.error.to_string().contains("remained blocked"));
        assert_eq!(fs::read(&target).unwrap(), b"old synthetic bytes");
        assert_eq!(fs::read(&temp).unwrap(), b"new synthetic bytes");
        drop(held);
    }

    #[test]
    fn a_different_target_is_not_overwritten_after_occupancy_clears() {
        let dir = TestDir::new();
        let (target, temp) = dir.files();
        let mut held = Some(locked(&target));
        let newer = dir.0.join("external.tmp");
        fs::write(&newer, b"newer external bytes").unwrap();
        let mut attempts = 0;
        let failure = retry_atomic_replace(
            &target,
            &temp,
            || validate(&dir.0, &target),
            || {
                attempts += 1;
                let result = fs::rename(&temp, &target);
                assert!(result.as_ref().is_err_and(retryable));
                drop(held.take());
                fs::rename(&newer, &target).unwrap();
                result
            },
        )
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert!(!failure.cleanup_allowed);
        assert!(failure.error.to_string().contains("version changed"));
        assert_eq!(fs::read(&target).unwrap(), b"newer external bytes");
        assert_eq!(fs::read(&temp).unwrap(), b"new synthetic bytes");
    }

    #[test]
    fn in_place_target_changes_and_revoked_path_validation_also_stop_retry() {
        let dir = TestDir::new();
        let (target, temp) = dir.files();
        let mut calls = 0;
        let failure = retry_atomic_replace(
            &target,
            &temp,
            || validate(&dir.0, &target),
            || {
                calls += 1;
                // Same length, same path and same identity; only the content changed.
                fs::write(&target, b"changed fake bytes!").unwrap();
                Err(io::Error::from_raw_os_error(5))
            },
        )
        .unwrap_err();
        assert_eq!(calls, 1);
        assert!(!failure.cleanup_allowed);
        assert!(failure.error.to_string().contains("version changed"));
        assert_eq!(fs::read(&target).unwrap(), b"changed fake bytes!");
        let mut checks = 0;
        let mut calls = 0;
        let failure = retry_atomic_replace(
            &target,
            &temp,
            || {
                checks += 1;
                if checks == 1 {
                    validate(&dir.0, &target)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Synthetic link/authorization rejection",
                    ))
                }
            },
            || {
                calls += 1;
                Err(io::Error::from_raw_os_error(32))
            },
        )
        .unwrap_err();
        assert_eq!(checks, 2);
        assert_eq!(calls, 1);
        assert_eq!(failure.error.kind(), io::ErrorKind::InvalidInput);
        assert!(temp.exists());
    }

    #[test]
    fn junction_substitution_is_never_followed_on_retry() {
        let dir = TestDir::new();
        let managed = dir.0.join("managed");
        let original = dir.0.join("original");
        let unrelated = dir.0.join("unrelated");
        fs::create_dir(&managed).unwrap();
        fs::create_dir(&unrelated).unwrap();
        let target = managed.join("target.txt");
        let temp = managed.join("synced.tmp");
        fs::write(&target, b"old synthetic bytes").unwrap();
        let mut file = File::create(&temp).unwrap();
        file.write_all(b"new synthetic bytes").unwrap();
        file.sync_all().unwrap();
        drop(file);
        fs::write(unrelated.join("target.txt"), b"unrelated synthetic bytes").unwrap();
        let mut attempts = 0;
        let failure = retry_atomic_replace(
            &target,
            &temp,
            || validate(&dir.0, &target),
            || {
                attempts += 1;
                fs::rename(&managed, &original).unwrap();
                let output = std::process::Command::new("cmd.exe")
                    .args(["/d", "/c", "mklink", "/j"])
                    .arg(&managed)
                    .arg(&unrelated)
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{output:?}");
                Err(io::Error::from_raw_os_error(5))
            },
        )
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert_eq!(failure.error.kind(), io::ErrorKind::InvalidInput);
        assert!(crate::is_indirect(&fs::symlink_metadata(&managed).unwrap()));
        // Only remove the fixture's junction, not the unrelated destination directory.
        fs::remove_dir(&managed).unwrap();
        assert_eq!(
            fs::read(unrelated.join("target.txt")).unwrap(),
            b"unrelated synthetic bytes"
        );
        assert_eq!(
            fs::read(original.join("target.txt")).unwrap(),
            b"old synthetic bytes"
        );
        assert_eq!(
            fs::read(original.join("synced.tmp")).unwrap(),
            b"new synthetic bytes"
        );
    }

    #[test]
    fn handle_cleanup_preserves_temp_when_validation_is_uncertain_and_removes_only_proven_object() {
        let dir = TestDir::new();
        let (target, temp) = dir.files();
        let original = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&temp)
            .unwrap();
        let proof = AtomicTempCleanup::capture(&target, &temp, &original).unwrap();
        assert!(!proof.cleanup(&target, &temp, &original, || false));
        drop(original);
        assert_eq!(fs::read(&target).unwrap(), b"old synthetic bytes");
        assert_eq!(fs::read(&temp).unwrap(), b"new synthetic bytes");

        let original = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&temp)
            .unwrap();
        let proof = AtomicTempCleanup::capture(&target, &temp, &original).unwrap();
        assert!(
            proof.cleanup(&target, &temp, &original, || validate(&dir.0, &target)
                .is_ok())
        );
        drop(original);
        assert!(!temp.exists());
        assert_eq!(fs::read(&target).unwrap(), b"old synthetic bytes");
    }

    #[test]
    fn other_errors_are_not_retried() {
        let dir = TestDir::new();
        let (target, temp) = dir.files();
        let mut attempts = 0;
        let failure = retry_atomic_replace(
            &target,
            &temp,
            || validate(&dir.0, &target),
            || {
                attempts += 1;
                Err(io::Error::from_raw_os_error(112))
            },
        )
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert_eq!(failure.error.raw_os_error(), Some(112));
    }
}
