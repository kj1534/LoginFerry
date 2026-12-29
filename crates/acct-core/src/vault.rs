use std::{
    collections::BTreeMap,
    fs::{self, File, Metadata, OpenOptions, TryLockError},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use acct_path_guard::is_config;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use tempfile::NamedTempFile;

use crate::{
    codex::identity::{parse_auth, refreshed_at},
    CoreError,
};

#[cfg(windows)]
mod windows_private;

pub const MAX_SIZE: usize = 48 * 1024 * 1024;

pub trait VaultCrypto: Send + Sync {
    fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>, CoreError>;
    fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, CoreError>;
}

#[cfg(windows)]
#[derive(Default)]
pub struct DpapiCrypto;

#[cfg(windows)]
impl DpapiCrypto {
    fn transform(data: &[u8], encrypt: bool) -> Result<Vec<u8>, CoreError> {
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::{
            Foundation::LocalFree,
            Security::Cryptography::{
                CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
            },
        };
        let blob = |data: &[u8]| -> Result<CRYPT_INTEGER_BLOB, CoreError> {
            Ok(CRYPT_INTEGER_BLOB {
                cbData: u32::try_from(data.len())
                    .map_err(|_| CoreError::InvalidConfig("Credential data is too large".into()))?,
                pbData: data.as_ptr().cast_mut(),
            })
        };
        let input = blob(data)?;
        let entropy = blob(b"CodexWorkspaceSwitcher/1")?;
        let mut output = CRYPT_INTEGER_BLOB::default();
        // DPAPI reads both input blobs and allocates the returned blob with LocalAlloc.
        unsafe {
            let ok = if encrypt {
                CryptProtectData(
                    &input,
                    null(),
                    &entropy,
                    null(),
                    null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output,
                )
            } else {
                CryptUnprotectData(
                    &input,
                    null_mut(),
                    &entropy,
                    null(),
                    null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output,
                )
            };
            if ok == 0 {
                return Err(CoreError::InvalidConfig(
                    "Windows DPAPI could not process the credential data under the current user"
                        .into(),
                ));
            }
            let bytes = if output.cbData == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec()
            };
            LocalFree(output.pbData.cast());
            Ok(bytes)
        }
    }
}

#[cfg(windows)]
impl VaultCrypto for DpapiCrypto {
    fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>, CoreError> {
        Self::transform(data, true)
    }
    fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, CoreError> {
        Self::transform(data, false)
    }
}

#[cfg(unix)]
#[derive(Default)]
pub struct UnixFileCrypto;

#[cfg(unix)]
impl VaultCrypto for UnixFileCrypto {
    fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>, CoreError> {
        Ok(data.to_vec())
    }
    fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, CoreError> {
        Ok(data.to_vec())
    }
}

#[cfg(test)]
pub struct NoopTestCrypto;

#[cfg(test)]
impl VaultCrypto for NoopTestCrypto {
    fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>, CoreError> {
        Ok(data.to_vec())
    }
    fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, CoreError> {
        Ok(data.to_vec())
    }
}

#[cfg(windows)]
pub type PlatformCrypto = DpapiCrypto;
#[cfg(unix)]
pub type PlatformCrypto = UnixFileCrypto;

fn checked_metadata(path: &Path) -> Result<Option<Metadata>, CoreError> {
    acct_path_guard::checked_metadata(path, None).map_err(path_error)
}

pub(crate) fn path_error(error: io::Error) -> CoreError {
    if error.kind() == io::ErrorKind::InvalidInput {
        CoreError::blocked(error.to_string())
    } else {
        error.into()
    }
}

pub fn reject_reparse_or_symlink(path: &Path) -> Result<(), CoreError> {
    checked_metadata(path).map(|_| ())
}

pub(crate) fn check_file(path: &Path) -> Result<(), CoreError> {
    if checked_metadata(path)?.is_some_and(|meta| !meta.is_file()) {
        return Err(CoreError::blocked("Expected a regular file"));
    }
    Ok(())
}

pub(crate) fn resolved_path(path: &Path) -> Result<PathBuf, CoreError> {
    reject_reparse_or_symlink(path)?;
    canonical_existing_prefix(path)
}

/// Resolve only a caller-designated directory root, before joining managed names.
/// Existing ancestors may be mounted on Windows. Unix retains its no-link policy.
pub(crate) fn resolved_root(path: &Path) -> Result<PathBuf, CoreError> {
    #[cfg(unix)]
    reject_reparse_or_symlink(path)?;
    canonical_existing_prefix(path)
}

fn canonical_existing_prefix(path: &Path) -> Result<PathBuf, CoreError> {
    let clean = absolute_lexical(path)?;
    let mut suffix = Vec::new();
    for ancestor in clean.ancestors() {
        match ancestor.canonicalize() {
            Ok(mut existing) => {
                for name in suffix.into_iter().rev() {
                    existing.push(name);
                }
                return Ok(existing);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if let Some(name) = ancestor.file_name() {
                    suffix.push(name);
                }
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(clean)
}

// Infallible constructors keep the original spelling on resolution errors.
// The normal file checks will then report the error at the point of use.
#[cfg(windows)]
pub(crate) fn mounted_root(path: &Path) -> PathBuf {
    resolved_root(path).unwrap_or_else(|_| path.to_owned())
}

fn absolute_lexical(path: &Path) -> io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let mut clean = PathBuf::new();
    for part in absolute.components() {
        if part == std::path::Component::ParentDir {
            clean.pop();
        } else {
            clean.push(part);
        }
    }
    Ok(clean)
}

pub(crate) fn within(path: &Path, dir: &Path) -> bool {
    #[cfg(unix)]
    {
        path.starts_with(dir)
    }
    #[cfg(windows)]
    {
        acct_path_guard::windows_strip_prefix(path, dir).is_some()
    }
}

pub fn read_bytes(path: &Path, optional: bool) -> Result<Option<Vec<u8>>, CoreError> {
    check_file(path)?;
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if optional && err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_SIZE as u64 {
        return Err(CoreError::InvalidConfig(
            "Expected a regular file no larger than 48 MiB".into(),
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_SIZE as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_SIZE {
        return Err(CoreError::InvalidConfig("File exceeds 48 MiB".into()));
    }
    Ok(Some(bytes))
}

pub(crate) fn create_private_dir(path: &Path) -> Result<(), CoreError> {
    reject_reparse_or_symlink(path)?;
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    reject_reparse_or_symlink(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn atomic_write(path: &Path, data: &[u8]) -> Result<(), CoreError> {
    atomic_write_checked(path, data, true)
}

/// User-managed directories such as systemd/user must retain their permissions.
pub(crate) fn atomic_write_external(path: &Path, data: &[u8]) -> Result<(), CoreError> {
    atomic_write_checked(path, data, false)
}

fn atomic_write_checked(path: &Path, data: &[u8], private_parent: bool) -> Result<(), CoreError> {
    if is_config(path) || is_config(&resolved_path(path)?) {
        return Err(CoreError::blocked(
            "Writing config.toml is forbidden by the shared writer",
        ));
    }
    persist_file(path, data, private_parent, false)
}

pub(crate) fn write_headless_config(
    accounts_root: &Path,
    home: &Path,
    data: &[u8],
) -> Result<(), CoreError> {
    let root = resolved_path(accounts_root)?;
    let home = resolved_path(home)?;
    if !home
        .parent()
        .is_some_and(|parent| within(parent, &root) && within(&root, parent))
    {
        return Err(CoreError::blocked(
            "Headless configuration must be in a direct child of the isolated accounts directory",
        ));
    }
    persist_file(&home.join("config.toml"), data, true, true)
}

fn persist_file(
    path: &Path,
    data: &[u8],
    private_parent: bool,
    allow_headless_config: bool,
) -> Result<(), CoreError> {
    if data.len() > MAX_SIZE {
        return Err(CoreError::InvalidConfig("File exceeds 48 MiB".into()));
    }
    let absolute = std::path::absolute(path)?;
    let parent = absolute
        .parent()
        .ok_or_else(|| CoreError::InvalidArgs("File path has no parent directory".into()))?;
    check_file(&absolute)?;
    if cfg!(unix) && private_parent {
        create_private_dir(parent)?;
    } else {
        fs::create_dir_all(parent)?;
        // The parent may itself be a mounted OS base. Recheck the file path
        // so only components below that base are subject to the no-link rule.
        check_file(&absolute)?;
    }
    #[cfg(windows)]
    let protection = private_parent
        .then(windows_private::PrivateAcl::current)
        .transpose()?;
    #[cfg(windows)]
    let mut file = match &protection {
        Some(acl) => tempfile::Builder::new()
            .disable_cleanup(true)
            .make_in(parent, |path| acl.open_new(path))?,
        None => NamedTempFile::new_in(parent)?,
    };
    #[cfg(not(windows))]
    let mut file = NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    {
        use acct_path_guard::{retry_atomic_replace, AtomicTempCleanup, RETAINED_TEMP_HINT};
        // Even a failed validation may leave this pathname referring to a
        // different object. Never let TempPath's destructor delete by name.
        file.disable_cleanup(true);
        if let Some(acl) = &protection {
            acl.verify_named_file(file.path(), file.as_file())?;
        }
        let mut write = || -> io::Result<()> {
            file.as_file_mut().write_all(data)?;
            file.as_file_mut().flush()?;
            file.as_file().sync_all()
        };
        if let Err(error) = write() {
            return Err(
                io::Error::new(error.kind(), format!("{error}. {RETAINED_TEMP_HINT}")).into(),
            );
        }
        let temp_path = file.path().to_owned();
        let check = || -> Result<(), CoreError> {
            check_file(&absolute)?;
            if !allow_headless_config
                && (is_config(&absolute) || is_config(&resolved_path(&absolute)?))
            {
                return Err(CoreError::blocked(
                    "Writing config.toml is forbidden by the shared writer",
                ));
            }
            Ok(())
        };
        let proof = AtomicTempCleanup::capture(&absolute, &temp_path, file.as_file());
        let mut file = Some(file);
        let mut committed = None;
        if let Err(failure) = retry_atomic_replace(&absolute, &temp_path, check, || {
            if let Some(acl) = &protection {
                acl.verify_named_file(
                    &temp_path,
                    file.as_ref().expect("retained synced tempfile").as_file(),
                )?;
            }
            match file
                .take()
                .expect("retained synced tempfile")
                .persist(&absolute)
            {
                Ok(result) => {
                    committed = Some(result);
                    Ok(())
                }
                Err(err) => {
                    file = Some(err.file);
                    Err(err.error)
                }
            }
        }) {
            let cleaned = failure.cleanup_allowed
                && proof.zip(file.as_ref()).is_some_and(|(proof, original)| {
                    proof.cleanup(&absolute, &temp_path, original.as_file(), || {
                        check().is_ok()
                    })
                });
            return Err(if cleaned {
                failure.error
            } else {
                match failure.error {
                    CoreError::Io(error) => {
                        io::Error::new(error.kind(), format!("{error}. {RETAINED_TEMP_HINT}"))
                            .into()
                    }
                    CoreError::PreflightBlocked { message, details } => {
                        CoreError::PreflightBlocked {
                            message: format!("{message}. {RETAINED_TEMP_HINT}"),
                            details,
                        }
                    }
                    error => CoreError::blocked(format!("{error}. {RETAINED_TEMP_HINT}")),
                }
            });
        }
        if let Some(acl) = &protection {
            let checked = check().and_then(|()| {
                let file = committed.as_ref().ok_or_else(|| {
                    CoreError::Internal("Persisted credential file handle missing".into())
                })?;
                acl.verify_named_file(&absolute, file)?;
                Ok(())
            });
            if checked.is_err() {
                return Err(CoreError::RecoveryRequired(
                    "The private credential replacement completed, but its final owner, permissions or file identity could not be verified. Inspect the original file before retrying.".into()));
            }
        }
    }
    #[cfg(not(windows))]
    {
        // The existing non-Windows path is unchanged.
        let _ = allow_headless_config;
        file.write_all(data)?;
        file.flush()?;
        file.as_file().sync_all()?;
        check_file(&absolute)?;
        file.persist(&absolute).map_err(|err| err.error)?;
    }
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub(crate) fn remove_file(path: &Path) -> Result<(), CoreError> {
    if is_config(path) || is_config(&resolved_path(path)?) {
        return Err(CoreError::blocked(
            "Removing config.toml is forbidden by the shared writer",
        ));
    }
    check_file(path)?;
    fs::remove_file(path)?;
    #[cfg(unix)]
    File::open(
        std::path::absolute(path)?
            .parent()
            .expect("file has parent"),
    )?
    .sync_all()?;
    Ok(())
}

pub struct OperationLock {
    _file: File,
}

impl OperationLock {
    pub fn acquire(data_dir: &Path) -> Result<Self, CoreError> {
        Self::at(&resolved_root(data_dir)?, "operation.lock")
    }

    pub(crate) fn acquire_existing_shared(data_dir: &Path) -> Result<Option<Self>, CoreError> {
        Self::shared_if_present(&resolved_root(data_dir)?, "operation.lock")
    }

    pub(crate) fn shared_if_present(dir: &Path, name: &str) -> Result<Option<Self>, CoreError> {
        let path = dir.join(name);
        let file = match Self::open_lock(&path, false) {
            Ok(file) => file,
            Err(CoreError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(None)
            }
            Err(error) => return Err(error),
        };
        let result = file.try_lock_shared();
        Self::finish_lock(file, result).map(Some)
    }

    pub(crate) fn at(dir: &Path, name: &str) -> Result<Self, CoreError> {
        create_private_dir(dir)?;
        let file = Self::open_lock(&dir.join(name), true)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        let result = file.try_lock();
        Self::finish_lock(file, result)
    }

    fn open_lock(path: &Path, create: bool) -> Result<File, CoreError> {
        check_file(path)?;
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(create)
            .create(create)
            .truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            let file = options.open(path)?;
            let meta = file.metadata()?;
            if !meta.is_file() || meta.nlink() != 1 {
                return Err(CoreError::blocked("Expected a private regular lock file"));
            }
            Ok(file)
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
            };
            // A competing process must not replace the name while this handle is locked.
            options
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            let file = options.open(path)?;
            check_file(path)?;
            Ok(file)
        }
    }

    fn finish_lock(file: File, result: Result<(), TryLockError>) -> Result<Self, CoreError> {
        match result {
            Ok(()) => Ok(Self { _file: file }),
            Err(TryLockError::WouldBlock) => Err(CoreError::blocked(
                "Another account operation is already running",
            )),
            Err(TryLockError::Error(err)) => Err(err.into()),
        }
    }
}

#[cfg(unix)]
impl Drop for OperationLock {
    fn drop(&mut self) {
        // A concurrently forked child can retain this descriptor until exec.
        let _ = self._file.unlock();
    }
}

#[cfg(all(test, windows))]
pub(crate) fn junction(link: &Path, target: &Path) {
    let output = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/j"])
        .arg(link)
        .arg(target)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

#[cfg(all(test, unix))]
#[test]
fn operation_guard_releases_lock_with_an_open_duplicate() {
    let dir = tempfile::tempdir().unwrap();
    let guard = OperationLock::acquire(dir.path()).unwrap();
    let duplicate = guard._file.try_clone().unwrap();
    drop(guard);
    assert!(OperationLock::acquire(dir.path()).is_ok());
    drop(duplicate);
}

pub fn encode_json<T: Serialize>(value: &T) -> Result<Vec<u8>, CoreError> {
    let mut data = serde_json::to_vec_pretty(value)
        .map_err(|_| CoreError::Internal("Cannot encode JSON".into()))?;
    data.push(b'\n');
    Ok(data)
}

pub fn decode_json<T: DeserializeOwned>(raw: &[u8], label: &str) -> Result<T, CoreError> {
    serde_json::from_slice(raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw))
        .map_err(|_| CoreError::InvalidConfig(format!("Invalid {label} JSON")))
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AccountRecord {
    pub alias: String,
    pub email: String,
    pub plan: String,
    pub auth: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub reauth_pending: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl AccountRecord {
    pub fn raw(&self) -> Result<Vec<u8>, CoreError> {
        STANDARD.decode(&self.auth).map_err(|_| {
            CoreError::InvalidConfig("Vault entry contains invalid authentication data".into())
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Vault {
    pub version: u32,
    pub accounts: BTreeMap<String, AccountRecord>,
    #[serde(default)]
    pub workspace: Option<Value>,
    #[serde(default, rename = "workspaceOwners")]
    pub workspace_owners: Vec<String>,
}

impl Default for Vault {
    fn default() -> Self {
        Self {
            version: 1,
            accounts: BTreeMap::new(),
            workspace: None,
            workspace_owners: Vec::new(),
        }
    }
}

impl Vault {
    pub fn put_account(
        &mut self,
        raw: &[u8],
        alias: &str,
        current: bool,
    ) -> Result<String, CoreError> {
        let identity = parse_auth(raw)?;
        let owner = identity.owner();
        let previous = self.accounts.get(&owner);
        if let Some(previous) = previous.filter(|entry| entry.reauth_pending) {
            if previous.raw()? != raw {
                return Err(CoreError::blocked("A newly authorized Codex grant is awaiting application. Do not overwrite it with an older login"));
            }
        }
        let pending = previous.is_some_and(|entry| entry.reauth_pending);
        if let Some(previous) = previous.filter(|_| !current) {
            let older = previous.raw()?;
            if older != raw && refreshed_at(raw) <= refreshed_at(&older) {
                return Err(CoreError::blocked(
                    "The vault already holds newer or incomparable credentials for this account",
                ));
            }
        }
        let alias = if alias.trim().is_empty() {
            previous.map_or_else(|| identity.email.clone(), |record| record.alias.clone())
        } else {
            alias.trim().to_owned()
        };
        self.accounts.insert(
            owner.clone(),
            AccountRecord {
                alias,
                email: identity.email,
                plan: identity.plan,
                auth: STANDARD.encode(raw),
                reauth_pending: pending,
            },
        );
        Ok(owner)
    }
}

pub struct VaultStore<'a> {
    pub path: PathBuf,
    pub(crate) crypto: &'a dyn VaultCrypto,
}

impl<'a> VaultStore<'a> {
    pub fn new(data_dir: &Path, crypto: &'a dyn VaultCrypto) -> Self {
        #[cfg(windows)]
        let data_dir = mounted_root(data_dir);
        let file = if cfg!(windows) {
            "accounts.dpapi"
        } else {
            "accounts.json"
        };
        Self {
            path: data_dir.join(file),
            crypto,
        }
    }

    pub fn load(&self) -> Result<Vault, CoreError> {
        self.decode(read_bytes(&self.path, true)?.as_deref())
    }

    pub(crate) fn decode(&self, raw: Option<&[u8]>) -> Result<Vault, CoreError> {
        let Some(raw) = raw else {
            return Ok(Vault::default());
        };
        let vault: Vault = decode_json(&self.crypto.decrypt(raw)?, "account vault")?;
        if vault.version != 1 {
            return Err(CoreError::InvalidConfig(
                "Unsupported account vault version".into(),
            ));
        }
        Ok(vault)
    }

    pub(crate) fn encode(&self, vault: &Vault) -> Result<Vec<u8>, CoreError> {
        self.crypto.encrypt(&encode_json(vault)?)
    }

    pub fn save(&self, vault: &Vault) -> Result<(), CoreError> {
        atomic_write(&self.path, &self.encode(vault)?)
    }
}

#[cfg(all(test, windows))]
mod atomic_replace_tests {
    use super::*;
    use std::{os::windows::fs::OpenOptionsExt, thread, time::Duration};

    #[test]
    fn synced_vault_writer_retries_a_transient_destination_handle_and_cleans_failed_temp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture.json");
        atomic_write(&path, b"old fixture").unwrap();
        let hold = || {
            OpenOptions::new()
                .read(true)
                .share_mode(3)
                .open(&path)
                .unwrap()
        };
        let locked = hold();
        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(70));
            drop(locked);
        });
        atomic_write(&path, b"updated fixture").unwrap();
        release.join().unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"updated fixture");

        let held = hold();
        let error = atomic_write(&path, b"must not replace").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Atomic replacement remained blocked"),
            "unexpected persistence error: {error}"
        );
        assert_eq!(fs::read(&path).unwrap(), b"updated fixture");
        drop(held);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
