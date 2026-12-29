mod removed;
mod retained;

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

use acct_protocol::{
    AccountEntry, AccountProvider, AccountScope, AccountsListData, AgyQuotaEntry, CodexQuotaEntry,
    CodexQuotaSource, JobBinding, JobResumePlan, QuotaWindow, WakeupAccountStatus, WakeupPlanData,
    WarmupData, WarmupResult,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{
    identity::{parse_auth, refreshed_at, same_refresh_grant, Identity},
    isolated_env,
    quota::{self, QuotaOptions, FILE_AUTH},
};
use crate::{
    journal::{home_string, Journal},
    native_lock::{NativeLockSet, NativeResource},
    paths::Paths,
    process::{self, command_for},
    vault::{
        atomic_write, create_private_dir, decode_json, encode_json, read_bytes,
        reject_reparse_or_symlink, remove_file, resolved_path, resolved_root, within,
        write_headless_config, OperationLock, PlatformCrypto,
    },
    CoreError,
};

// Unlike std::fs::rename on Unix, this never replaces an empty directory.
#[cfg(target_os = "linux")]
fn rename_new_directory(from: &Path, to: &Path) -> io::Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let from = CString::new(from.as_os_str().as_bytes())?;
    let to = CString::new(to.as_os_str().as_bytes())?;
    // Some static musl builds do not export the renameat2 wrapper. Invoke the
    // Linux syscall directly; an unsupported kernel/filesystem fails closed.
    // SAFETY: both C strings are live, NUL-terminated, checked absolute paths;
    // variadic syscall arguments have the correct machine-word width.
    if unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD as libc::c_long,
            from.as_ptr(),
            libc::AT_FDCWD as libc::c_long,
            to.as_ptr(),
            libc::RENAME_NOREPLACE as libc::c_long,
        )
    } == 0
    {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
#[cfg(target_os = "macos")]
fn rename_new_directory(from: &Path, to: &Path) -> io::Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let from = CString::new(from.as_os_str().as_bytes())?;
    let to = CString::new(to.as_os_str().as_bytes())?;
    // SAFETY: both C strings remain live and are absolute checked paths.
    if unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
#[cfg(windows)]
fn rename_new_directory(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::MoveFileW;
    let from: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
    let to: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: buffers are live NUL-terminated Windows paths; MoveFileW refuses existing targets.
    if unsafe { MoveFileW(from.as_ptr(), to.as_ptr()) } != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn rename_new_directory(_from: &Path, _to: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "No no-replace directory publication on this platform",
    ))
}

#[cfg(all(test, any(windows, target_os = "linux", target_os = "macos")))]
#[test]
fn publish_new_directory_never_replaces_an_existing_empty_directory() {
    let scratch = tempfile::tempdir().unwrap();
    let from = scratch.path().join("source");
    let to = scratch.path().join("destination");
    fs::create_dir(&from).unwrap();
    fs::create_dir(&to).unwrap();
    fs::write(from.join("fixture"), b"synthetic").unwrap();

    assert!(rename_new_directory(&from, &to).is_err());
    assert_eq!(fs::read(from.join("fixture")).unwrap(), b"synthetic");
    assert_eq!(fs::read_dir(&to).unwrap().count(), 0);

    fs::remove_dir(&to).unwrap();
    rename_new_directory(&from, &to).unwrap();
    assert!(!from.exists());
    assert_eq!(fs::read(to.join("fixture")).unwrap(), b"synthetic");
}

#[cfg(test)]
mod native_slot_tests {
    use super::*;

    #[test]
    fn default_previews_are_read_only_and_reject_a_busy_physical_home() {
        let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let profile = temp.path().join("profile");
        fs::create_dir(&profile).unwrap();
        let paths = Paths::from_dirs(profile.clone(), temp.path().join("data"), None, None);
        let slots = Headless::from_paths(&paths).unwrap();
        // Deliberately construct legacy fixture homes without the managed
        // creation helpers: a first-ever dry-run must not create lock files.
        for alias in ["a", "b"] {
            let home = slots.home(alias).unwrap();
            fs::create_dir_all(&home).unwrap();
            fs::write(home.join("auth.json"), crate::codex::tests::auth(alias, 1)).unwrap();
        }
        let native_root = crate::native_lock::root_for(&profile).unwrap();
        assert!(slots.switch_default("b", true).is_ok());
        assert!(!paths.data_dir.exists());
        assert!(!native_root.exists());

        fs::create_dir(&paths.data_dir).unwrap();
        fs::write(slots.default_path(), encode_json(&"a").unwrap()).unwrap();
        assert!(
            crate::app::batch_switch::prepare(&paths, AccountScope::Headless, "a", "b").is_ok()
        );
        assert!(!native_root.exists());
        assert!(!paths.data_dir.join("headless-locks").exists());
        assert!(!paths.data_dir.join("operation.lock").exists());
        assert_eq!(slots.default_alias().unwrap().as_deref(), Some("a"));

        let mut other_paths = paths.clone();
        other_paths.data_dir = temp.path().join("other-data");
        let other = Headless::from_paths(&other_paths).unwrap();
        let held = other.slot_lock("b").unwrap();
        assert!(slots.switch_default("b", true).is_err());
        assert!(
            crate::app::batch_switch::prepare(&paths, AccountScope::Headless, "a", "b").is_err()
        );
        assert!(!paths.data_dir.join("headless-locks").exists());
        assert_eq!(slots.default_alias().unwrap().as_deref(), Some("a"));
        drop(held);
        assert!(slots.switch_default("b", false).is_ok());
        assert_eq!(slots.default_alias().unwrap().as_deref(), Some("b"));
    }

    #[test]
    fn physical_home_locks_cross_data_directories_but_not_unrelated_slots() {
        let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let profile = temp.path().join("profile");
        fs::create_dir(&profile).unwrap();
        let root = profile.join("accounts");
        let desktop = profile.join("desktop");
        let a = Headless::new(&root, &temp.path().join("data-a"), &desktop).unwrap();
        let b = Headless::new(&root.join("."), &temp.path().join("data-b"), &desktop).unwrap();
        let c = Headless::new(
            &profile.join("other-accounts"),
            &temp.path().join("data-c"),
            &desktop,
        )
        .unwrap();
        let home = a.init_headless_dir("Slot").unwrap();
        let raw = crate::codex::tests::auth("synthetic-owner", 1);
        atomic_write(&home.join("auth.json"), &raw).unwrap();
        let held = a.slot_lock("Slot").unwrap();
        assert!(b.slot_lock("Slot").is_err());
        #[cfg(windows)]
        assert!(b.slot_lock("slot").is_err());
        assert!(b.slot_lock("different").is_ok());
        assert!(c.slot_lock("Slot").is_ok());
        assert!(b.rename("Slot", "new-slot").is_err());
        assert!(b.remove("Slot").is_err());
        assert_eq!(fs::read(home.join("auth.json")).unwrap(), raw);
        assert!(!b.home("new-slot").unwrap().exists());
        drop(held);
        assert!(b.slot_lock("Slot").is_ok());

        let topology = a.topology_lock().unwrap();
        assert!(b.init_headless_dir("new-slot").is_err());
        assert!(b.slot_lock("Slot").is_ok());
        assert!(b.slot_lock("different").is_ok());
        drop(topology);
        assert!(b.init_headless_dir("new-slot").is_ok());
    }
}

pub fn validate_alias(alias: &str) -> Result<(), CoreError> {
    let valid = !alias.is_empty()
        && alias
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        && !matches!(
            alias.to_ascii_lowercase().as_str(),
            "." | ".." | "active" | "default"
        );
    #[cfg(windows)]
    let valid = valid && !alias.ends_with('.') && {
        let stem = alias
            .split('.')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        !matches!(stem.as_str(), "con" | "prn" | "aux" | "nul")
            && !["com", "lpt"].iter().any(|p| {
                stem.strip_prefix(p)
                    .is_some_and(|suffix| matches!(suffix.as_bytes(), [b'1'..=b'9']))
            })
    };
    if !valid {
        return Err(CoreError::InvalidArgs(
            "Invalid headless account alias".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub enum RunTarget<'a> {
    Alias(&'a str),
    ForJob(&'a str),
}

pub struct RunResult {
    pub exit_code: i32,
    pub binding_error: Option<CoreError>,
    pub token_persistence_error: Option<CoreError>,
}

struct PreparedCodexRun {
    home: PathBuf,
    _slot_lease: SlotGuard,
    owner: Option<String>,
    grant: Option<crate::grant_use::GrantUse>,
}

pub(crate) enum RestoreSlotFailure {
    BeforeWrite(acct_protocol::CodexBackupItemReason),
    Unconfirmed,
}

/// The exact physical profile resource(s), plus legacy data-local alias
/// locks. Private fields prevent callers from constructing an alias-only guard.
pub(crate) struct SlotGuard {
    _native: NativeLockSet,
    _legacy: Vec<OperationLock>,
    root: PathBuf,
    data: PathBuf,
    homes: Vec<PathBuf>,
    topology: bool,
    desktop: Option<PathBuf>,
    exclusive: bool,
}

impl SlotGuard {
    fn covers(&self, headless: &Headless, home: &Path, topology: bool) -> bool {
        self.root == headless.root
            && self.data == headless.data
            && (!topology || self.topology)
            && self.homes.iter().any(|known| known == home)
    }

    /// A borrowed lease covers only the same resolved managed root, data
    /// directory, and actual physical slot. An alias alone is not a lease.
    pub(crate) fn covers_alias(&self, headless: &Headless, alias: &str) -> bool {
        self.exclusive
            && headless
                .home(alias)
                .is_ok_and(|home| self.covers(headless, &home, false))
    }
}

pub struct Headless {
    root: PathBuf,
    data: PathBuf,
    desktop: PathBuf,
}

impl Headless {
    pub fn new(
        accounts_root: &Path,
        data_dir: &Path,
        desktop_home: &Path,
    ) -> Result<Self, CoreError> {
        let root = resolved_root(accounts_root)?;
        let data = resolved_root(data_dir)?;
        let desktop = resolved_root(desktop_home)?;
        if root.to_str().is_none() {
            return Err(CoreError::InvalidConfig(
                "The headless accounts root must have a UTF-8 path for job bindings".into(),
            ));
        }
        if within(&root, &desktop)
            || within(&desktop, &root)
            || within(&data, &root)
            || within(&root, &data)
            || within(&data, &desktop)
        {
            return Err(CoreError::InvalidConfig(
                "Headless homes, the desktop home, and account data must use separate directories"
                    .into(),
            ));
        }
        Ok(Self {
            root,
            data,
            desktop,
        })
    }

    pub fn from_paths(paths: &Paths) -> Result<Self, CoreError> {
        reject_reparse_or_symlink(&paths.codex_accounts_root)?;
        Self::new(
            &paths.codex_accounts_root,
            &paths.data_dir,
            &paths.codex_desktop_home,
        )
    }

    pub fn home(&self, alias: &str) -> Result<PathBuf, CoreError> {
        validate_alias(alias)?;
        resolved_path(&self.root.join(alias))
    }

    pub fn init_headless_dir(&self, alias: &str) -> Result<PathBuf, CoreError> {
        let (home, _slot_guard) = self.acquire_slot(alias, true)?;
        self.ensure_file_storage(&home)?;
        Ok(home)
    }

    fn write_lock(&self) -> Result<OperationLock, CoreError> {
        let lock = OperationLock::acquire(&self.data)?;
        self.require_clear()?;
        Ok(lock)
    }

    fn switch_operation_lock(&self, dry_run: bool) -> Result<Option<OperationLock>, CoreError> {
        if dry_run {
            let guard = OperationLock::acquire_existing_shared(&self.data)?;
            self.require_clear()?;
            Ok(guard)
        } else {
            self.write_lock().map(Some)
        }
    }

    fn require_clear(&self) -> Result<(), CoreError> {
        Journal::new(&self.data, &PlatformCrypto::default()).require_clear()
    }

    fn native_fixture_home(&self) -> Result<&Path, CoreError> {
        self.root
            .parent()
            .ok_or_else(|| CoreError::blocked("Missing headless profile parent"))
    }

    fn grant_use(&self, raw: &[u8]) -> Result<crate::grant_use::GrantUse, CoreError> {
        crate::grant_use::GrantUse::acquire(
            &self.data,
            self.native_fixture_home()?,
            crate::grant_use::Provider::Codex,
            crate::grant_use::Fingerprint::from_codex_auth(raw)?,
        )
    }

    fn finish_run_grant(
        &self,
        home: &Path,
        owner: Option<&str>,
        grant: Option<crate::grant_use::GrantUse>,
        verified_completion: bool,
    ) -> Result<(), CoreError> {
        let Some(grant) = grant else {
            return Ok(());
        };
        let raw = read_bytes(&home.join("auth.json"), false)?.expect("required auth file");
        let actual_owner = parse_auth(&raw)?.owner();
        if owner != Some(actual_owner.as_str()) {
            return Err(CoreError::RecoveryRequired("The managed Codex login changed during execution; the previous grant stays fenced. Check the original isolated profile before using it again".into()));
        }
        self.require_independent_grant(home, &raw)?;
        grant.finish(
            Some(crate::grant_use::Fingerprint::from_codex_auth(&raw)?),
            verified_completion,
        )?;
        if !verified_completion {
            return Err(CoreError::RecoveryRequired("The Codex child did not return a positively completed result. Its previous OAuth grant remains fenced even if the local file is unchanged. Check the original task and reauthorize this account before reusing an uncertain copied grant.".into()));
        }
        Ok(())
    }

    /// Same canonical accounts-root resource for shared and isolated
    /// credential mutations, independent of --data-dir. A caller holds its
    /// legacy data lock first; do not reacquire inside an already guarded scan.
    #[cfg(test)]
    fn topology_lock(&self) -> Result<NativeLockSet, CoreError> {
        let key = NativeResource::directory(&self.root)?;
        let guard = NativeLockSet::acquire(&self.data, self.native_fixture_home()?, &[key])?;
        guard.require_clear()?;
        Ok(guard)
    }

    fn acquire_slot(&self, alias: &str, create: bool) -> Result<(PathBuf, SlotGuard), CoreError> {
        self.require_clear()?;
        let lock = self.lock_slots(&[alias], create)?;
        let home = self.home(alias)?;
        if !lock.covers(self, &home, create) {
            return Err(CoreError::blocked(
                "The isolated account home changed while locking",
            ));
        }
        if !create && !home.is_dir() {
            return Err(CoreError::InvalidArgs(
                "Headless account was not found".into(),
            ));
        }
        if create {
            create_private_dir(&home)?;
        }
        Ok((home, lock))
    }

    pub(crate) fn slot_lock(&self, alias: &str) -> Result<SlotGuard, CoreError> {
        self.lock_slots(&[alias], false)
    }

    /// Topology writers and backup acquire every involved resource in one
    /// stable native order, then take sorted legacy alias locks. Never
    /// reacquire one of these resources inside the guarded operation.
    pub(crate) fn registry_slots_lock(&self, aliases: &[&str]) -> Result<SlotGuard, CoreError> {
        self.lock_slots(aliases, true)
    }

    /// Restore's admission reads the actual shared credential, in addition
    /// to registry/slot data. Lock that exact native desktop resource in the
    /// same set; normal isolated jobs need neither this nor the registry lock.
    pub(crate) fn restore_registry_lock(&self, aliases: &[&str]) -> Result<SlotGuard, CoreError> {
        self.lock_slots_with(aliases, true, true, true)
    }

    fn lock_slots(&self, aliases: &[&str], topology: bool) -> Result<SlotGuard, CoreError> {
        self.lock_slots_with(aliases, topology, false, true)
    }

    fn observe_slots(&self, aliases: &[&str]) -> Result<SlotGuard, CoreError> {
        self.lock_slots_with(aliases, false, false, false)
    }

    fn lock_slots_with(
        &self,
        aliases: &[&str],
        topology: bool,
        include_desktop: bool,
        exclusive: bool,
    ) -> Result<SlotGuard, CoreError> {
        let homes = aliases
            .iter()
            .map(|alias| self.home(alias))
            .collect::<Result<Vec<_>, _>>()?;
        let mut resources = homes
            .iter()
            .map(|home| NativeResource::directory(home))
            .collect::<Result<Vec<_>, _>>()?;
        if topology {
            resources.push(NativeResource::directory(&self.root)?);
        }
        let desktop = if include_desktop {
            let actual = resolved_root(&self.desktop)?;
            if actual != self.desktop {
                return Err(CoreError::blocked(
                    "The shared Codex home changed before locking",
                ));
            }
            resources.push(NativeResource::directory(&actual)?);
            Some(actual)
        } else {
            None
        };
        let native = if exclusive {
            NativeLockSet::acquire(&self.data, self.native_fixture_home()?, &resources)?
        } else {
            NativeLockSet::observe(&self.data, self.native_fixture_home()?, &resources)?
        };
        native.require_clear()?;
        let mut names = aliases
            .iter()
            .map(|alias| {
                #[cfg(windows)]
                let name = alias.to_ascii_lowercase();
                #[cfg(not(windows))]
                let name = (*alias).to_owned();
                name
            })
            .collect::<Vec<_>>();
        names.sort_unstable();
        names.dedup();
        let mut legacy = Vec::with_capacity(names.len());
        for name in names {
            let dir = self.data.join("headless-locks");
            let filename = format!("{name}.lock");
            if exclusive {
                legacy.push(OperationLock::at(&dir, &filename)?);
            } else {
                legacy.extend(OperationLock::shared_if_present(&dir, &filename)?);
            }
        }
        if aliases
            .iter()
            .zip(&homes)
            .any(|(alias, home)| self.home(alias).as_ref().ok() != Some(home))
            || desktop
                .as_ref()
                .is_some_and(|home| resolved_root(home).as_ref().ok() != Some(home))
        {
            return Err(CoreError::blocked(
                "The isolated account home changed while locking",
            ));
        }
        Ok(SlotGuard {
            _native: native,
            _legacy: legacy,
            root: self.root.clone(),
            data: self.data.clone(),
            homes,
            topology,
            desktop,
            exclusive,
        })
    }

    fn ensure_file_storage(&self, home: &Path) -> Result<(), CoreError> {
        crate::vault::check_file(&home.join("auth.json"))?;
        let path = home.join("config.toml");
        let bytes = read_bytes(&path, true)?.unwrap_or_default();
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| CoreError::InvalidConfig("Headless config.toml is not UTF-8".into()))?;
        let mut config: toml::Table = text
            .parse()
            .map_err(|_| CoreError::InvalidConfig("Invalid headless config.toml".into()))?;
        if config
            .get("cli_auth_credentials_store")
            .and_then(toml::Value::as_str)
            != Some("file")
        {
            config.insert(
                "cli_auth_credentials_store".into(),
                toml::Value::String("file".into()),
            );
            let updated = toml::to_string(&config).map_err(|_| {
                CoreError::InvalidConfig("Cannot serialize headless config.toml".into())
            })?;
            write_headless_config(&self.root, home, updated.as_bytes())?;
        }
        Ok(())
    }

    pub fn list_accounts(&self) -> Result<AccountsListData, CoreError> {
        let default = self.default_alias()?;
        let mut entries = Vec::new();
        for (alias, home) in self.slot_dirs()? {
            if let Some(raw) = read_bytes(&home.join("auth.json"), true)? {
                let identity = parse_auth(&raw).ok();
                let quota_identity = identity.as_ref().map(Identity::owner);
                let email = identity.map(|identity| identity.email);
                entries.push(AccountEntry {
                    reauth_identity: quota_identity.clone(),
                    quota_identity,
                    reauth_pending: None,
                    login_save_state: None,
                    login_save_binding: None,
                    provider: AccountProvider::Codex,
                    active: default
                        .as_deref()
                        .is_some_and(|name| same_alias(name, &alias)),
                    alias,
                    scope: Some(AccountScope::Headless),
                    codex_home: Some(home_string(&home)),
                    email,
                    auth_method: None,
                    project_id: None,
                    project_name: None,
                    location: None,
                    user_tier: None,
                });
            }
        }
        Ok(AccountsListData { accounts: entries })
    }

    pub(crate) fn slot_dirs(&self) -> Result<Vec<(String, PathBuf)>, CoreError> {
        reject_reparse_or_symlink(&self.root)?;
        let mut entries = Vec::new();
        if !self.root.try_exists()? {
            return Ok(entries);
        }
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let alias = entry.file_name().to_string_lossy().into_owned();
            if validate_alias(&alias).is_err() || !entry.file_type()?.is_dir() {
                continue;
            }
            let home = entry.path();
            reject_reparse_or_symlink(&home)?;
            entries.push((alias, home));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(entries)
    }

    pub(crate) fn registered_slots(&self) -> Result<Vec<(String, PathBuf)>, CoreError> {
        let mut slots = Vec::new();
        for (alias, home) in self.slot_dirs()? {
            let auth = home.join("auth.json");
            let config = home.join("config.toml");
            reject_reparse_or_symlink(&auth)?;
            reject_reparse_or_symlink(&config)?;
            if auth.is_file() || config.is_file() {
                slots.push((alias, home));
            }
        }
        Ok(slots)
    }

    fn default_path(&self) -> PathBuf {
        self.data.join("headless-default.json")
    }

    pub(crate) fn default_alias(&self) -> Result<Option<String>, CoreError> {
        read_bytes(&self.default_path(), true)?
            .map(|raw| {
                let alias: String = decode_json(&raw, "headless default")?;
                validate_alias(&alias).map_err(|_| {
                    CoreError::InvalidConfig("Invalid headless default alias".into())
                })?;
                Ok(alias)
            })
            .transpose()
    }

    pub(crate) fn switch_default(&self, alias: &str, dry_run: bool) -> Result<(), CoreError> {
        self.switch_default_checked(alias, dry_run, None)
    }

    pub(crate) fn switch_default_checked(
        &self,
        alias: &str,
        dry_run: bool,
        expected: Option<(Option<&str>, &str)>,
    ) -> Result<(), CoreError> {
        let _operation = self.switch_operation_lock(dry_run)?;
        let guard = if dry_run {
            self.observe_slots(&[alias])?
        } else {
            self.slot_lock(alias)?
        };
        let home = self.home(alias)?;
        if !guard.covers(self, &home, false) || !home.is_dir() {
            return Err(CoreError::blocked(
                "The isolated default home changed or disappeared",
            ));
        }
        let auth = home.join("auth.json");
        let raw = read_bytes(&auth, true)?.ok_or_else(|| {
            CoreError::blocked("Sign in to the headless account before selecting it")
        })?;
        let owner = parse_auth(&raw)?.owner();
        if let Some((from, to)) = expected {
            if self.default_alias()?.as_deref() != from || owner != to {
                return Err(CoreError::blocked("The isolated account selection changed"));
            }
        }
        reject_reparse_or_symlink(&self.default_path())?;
        if !dry_run {
            atomic_write(&self.default_path(), &encode_json(&alias)?)?;
        }
        Ok(())
    }

    /// A single target-device default change, including a proven absent
    /// current pointer. Bind both physical homes and the exact pointer bytes
    /// before using the same guarded default writer as the ordinary CLI.
    pub(crate) fn switch_intent(
        &self,
        check: &mut crate::app::switch_intent::Check<'_>,
    ) -> Result<acct_protocol::SwitchData, CoreError> {
        use crate::native_lock::object_fingerprint;
        use acct_protocol::{SwitchData, SwitchIntentAccount, SwitchScope};
        let dry_run = check.dry_run();
        let alias = check.request.target_alias.clone();
        if check.request.scope != SwitchScope::HeadlessDefault
            || !acct_protocol::valid_switch_intent_request(check.request)
        {
            return Err(CoreError::InvalidArgs(
                "Invalid isolated Codex switch intent".into(),
            ));
        }
        validate_alias(&alias)?;
        let _operation = self.switch_operation_lock(dry_run)?;
        let pointer = self.default_path();
        let before = read_bytes(&pointer, true)?;
        let source_alias = before
            .as_ref()
            .map(|raw| {
                let source: String = decode_json(raw, "headless default")?;
                validate_alias(&source)?;
                Ok::<_, CoreError>(source)
            })
            .transpose()?;
        if source_alias
            .as_deref()
            .is_some_and(|source| same_alias(source, &alias))
        {
            return Err(CoreError::blocked(
                "The isolated account is already the default",
            ));
        }
        let mut aliases = vec![alias.as_str()];
        aliases.extend(source_alias.as_deref());
        let guard = if dry_run {
            self.observe_slots(&aliases)?
        } else {
            self.lock_slots(&aliases, false)?
        };
        let read_slot = |alias: &str| -> Result<_, CoreError> {
            let home = self.home(alias)?;
            if !guard.covers(self, &home, false) || !home.is_dir() {
                return Err(CoreError::blocked(
                    "The isolated default home changed or disappeared",
                ));
            }
            let object = object_fingerprint(&home)?;
            let raw = read_bytes(&home.join("auth.json"), true)?.ok_or_else(|| {
                CoreError::blocked("The isolated profile login is unavailable; inspect the device")
            })?;
            let identity = parse_auth(&raw)?;
            let row = SwitchIntentAccount {
                alias: alias.into(),
                owner: identity.owner(),
                home: home_string(&home),
                saved: true,
                reauth_pending: false,
                email: Some(identity.email),
            };
            Ok((home, object, raw, row))
        };
        let destination = read_slot(&alias)?;
        let source = source_alias.as_deref().map(read_slot).transpose()?;
        if source.as_ref().is_some_and(|slot| slot.1 == destination.1) {
            return Err(CoreError::blocked(
                "The two isolated aliases resolve to the same physical home",
            ));
        }
        let verify_slot =
            |slot: &(PathBuf, [u8; 32], Vec<u8>, SwitchIntentAccount)| -> Result<bool, CoreError> {
                Ok(self.home(&slot.3.alias)? == slot.0
                    && guard.covers(self, &slot.0, false)
                    && object_fingerprint(&slot.0)? == slot.1
                    && read_bytes(&slot.0.join("auth.json"), true)?.as_ref() == Some(&slot.2))
            };
        let verify_profiles = || -> Result<bool, CoreError> {
            Ok(verify_slot(&destination)?
                && match &source {
                    Some(slot) => verify_slot(slot)?,
                    None => true,
                })
        };
        if read_bytes(&pointer, true)? != before || !verify_profiles()? {
            return Err(CoreError::blocked(
                "The isolated default selection changed during preparation",
            ));
        }
        check.observe(
            source.as_ref().map(|slot| slot.3.clone()),
            destination.3.clone(),
            None,
            None,
            &[
                before.as_deref(),
                source.as_ref().map(|slot| slot.2.as_slice()),
                source.as_ref().map(|slot| slot.1.as_slice()),
                Some(destination.2.as_slice()),
                Some(destination.1.as_slice()),
            ],
        )?;
        if !dry_run {
            if read_bytes(&pointer, true)? != before || !verify_profiles()? {
                return Err(CoreError::blocked(
                    "The isolated default selection changed during confirmation",
                ));
            }
            let after = encode_json(&alias)?;
            atomic_write(&pointer, &after)?;
            if read_bytes(&pointer, true)?.as_ref() != Some(&after) || !verify_profiles()? {
                return Err(CoreError::CommandFailed("The isolated default may have changed; inspect the current state before another operation".into()));
            }
        }
        Ok(SwitchData {
            dry_run,
            provider: AccountProvider::Codex,
            target_alias: alias,
            scope: Some(SwitchScope::HeadlessDefault),
            state_backend: None,
            actions: vec!["Set the default headless Codex account".into()],
            rollback_available: false,
            sessions: Vec::new(),
        })
    }

    /// Compare the exact active and destination profiles under the same
    /// operation and slot locks that protect default changes and managed jobs.
    pub(crate) fn batch_default(
        &self,
        check: &mut crate::app::batch_switch::Check<'_>,
        dry_run: bool,
    ) -> Result<(), CoreError> {
        let _operation = self.switch_operation_lock(dry_run)?;
        if same_alias(check.from, check.to) || self.default_alias()?.as_deref() != Some(check.from)
        {
            return Err(CoreError::blocked("The isolated default selection changed"));
        }
        let guard = if dry_run {
            self.observe_slots(&[check.from, check.to])?
        } else {
            self.lock_slots(&[check.from, check.to], false)?
        };
        let from = self.home(check.from)?;
        let to = self.home(check.to)?;
        if !guard.covers(self, &from, false) || !guard.covers(self, &to, false) {
            return Err(CoreError::blocked(
                "The isolated default homes changed while locking",
            ));
        }
        let source = from.join("auth.json");
        let target = to.join("auth.json");
        let original = read_bytes(&source, false)?.expect("required file");
        let saved = read_bytes(&target, false)?.expect("required file");
        let row =
            |alias: &str, home: &Path, raw: &[u8], active| -> Result<AccountEntry, CoreError> {
                let id = parse_auth(raw)?;
                let owner = id.owner();
                Ok(AccountEntry {
                    provider: AccountProvider::Codex,
                    scope: Some(AccountScope::Headless),
                    alias: alias.into(),
                    active,
                    codex_home: Some(home_string(home)),
                    email: Some(id.email),
                    quota_identity: Some(owner.clone()),
                    reauth_identity: Some(owner),
                    reauth_pending: None,
                    project_id: None,
                    project_name: None,
                    auth_method: None,
                    location: None,
                    user_tier: None,
                    login_save_state: None,
                    login_save_binding: None,
                })
            };
        check.observe(
            row(check.from, &from, &original, true)?,
            row(check.to, &to, &saved, false)?,
            None,
            &[&original, &saved],
        )?;
        if !dry_run {
            if read_bytes(&source, false)?.as_ref() != Some(&original)
                || read_bytes(&target, false)?.as_ref() != Some(&saved)
                || self.default_alias()?.as_deref() != Some(check.from)
            {
                return Err(CoreError::blocked(
                    "An isolated profile changed during confirmation",
                ));
            }
            atomic_write(&self.default_path(), &encode_json(&check.to)?)?;
            // Unmanaged native clients do not hold our locks. Refuse a positive
            // receipt if an outside writer raced the pointer update. Never undo
            // an uncertain outcome by blindly overwriting a newer selection.
            if self.default_alias()?.as_deref() != Some(check.to)
                || read_bytes(&source, false)?.as_ref() != Some(&original)
                || read_bytes(&target, false)?.as_ref() != Some(&saved)
            {
                return Err(CoreError::CommandFailed("The default was written but profiles changed; inspect the device before another action".into()));
            }
        }
        Ok(())
    }

    pub fn login_headless(
        &self,
        alias: &str,
        binary: Option<&Path>,
    ) -> Result<Identity, CoreError> {
        self.login(alias, binary, false, false)
    }

    pub(crate) fn login(
        &self,
        alias: &str,
        binary: Option<&Path>,
        json: bool,
        device_auth: bool,
    ) -> Result<Identity, CoreError> {
        let binary = quota::resolve_codex(binary)?;
        self.login_with(alias, |stage| {
            native_login(&binary, json, stage, device_auth)
        })
    }

    pub(crate) fn login_with(
        &self,
        alias: &str,
        runner: impl FnOnce(&Path) -> Result<(), CoreError>,
    ) -> Result<Identity, CoreError> {
        let _operation = self.write_lock()?;
        let (home, _lock) = self.acquire_slot(alias, true)?;
        let auth = home.join("auth.json");
        let previous = read_bytes(&auth, true)?;
        let owner = previous
            .as_deref()
            .map(parse_auth)
            .transpose()?
            .map(|id| id.owner());
        let stage = tempfile::Builder::new()
            .prefix(".login ")
            .tempdir_in(&self.root)?;
        self.ensure_file_storage(stage.path())?;
        runner(stage.path())?;
        let raw = read_bytes(&stage.path().join("auth.json"), true)?
            .ok_or(CoreError::LoginNoCredential)?;
        let identity = parse_auth(&raw)?;
        if owner
            .as_ref()
            .is_some_and(|expected| expected != &identity.owner())
        {
            return Err(CoreError::CredentialInvalid(
                "The new Codex login does not match the selected isolated account and workspace"
                    .into(),
            ));
        }
        if read_bytes(&auth, true)? != previous {
            return Err(CoreError::blocked(
                "The isolated Codex login changed during authorization. Close its writers and retry",
            ));
        }
        self.require_independent_grant(&home, &raw)?;
        // Commit only the verified new grant, retaining the existing profile and
        // job binding. A fresh provider login may have the same refresh timestamp.
        self.ensure_file_storage(&home)?;
        let snapshot_path = home.join(".acct-refresh.json");
        let snapshot = self.refresh_snapshot(&home, &raw, true)?;
        atomic_write(&auth, &raw)?;
        if let Err(error) = atomic_write(&snapshot_path, &snapshot) {
            if read_bytes(&auth, true)?.as_deref() == Some(raw.as_slice()) {
                let rollback = match previous.as_deref() {
                    Some(previous) => atomic_write(&auth, previous),
                    None => remove_file(&auth),
                };
                if rollback.is_ok() {
                    let retained = stage.keep();
                    return Err(CoreError::LoginSaveFailed(format!(
                        "The isolated login could not be saved; a private recovery profile was retained at {}. {error}",
                        retained.display()
                    )));
                }
            }
            let retained = stage.keep();
            return Err(CoreError::RecoveryRequired(format!(
                "The isolated login changed or rollback failed. Preserve the private recovery profile at {}",
                retained.display()
            )));
        }
        Ok(identity)
    }

    pub fn verify(&self, alias: &str) -> Result<Identity, CoreError> {
        let raw = read_bytes(&self.home(alias)?.join("auth.json"), false)?.expect("required file");
        parse_auth(&raw)
    }

    pub fn save(&self, alias: &str) -> Result<Identity, CoreError> {
        let (home, _lock) = self.acquire_slot(alias, false)?;
        self.save_at(&home)
    }

    /// Classify an isolated backup target without making any filesystem changes.
    pub(crate) fn backup_restore_reason(
        &self,
        alias: &str,
        raw: &[u8],
    ) -> acct_protocol::CodexBackupItemReason {
        use acct_protocol::CodexBackupItemReason as Reason;
        let Ok(home) = self.home(alias) else {
            return Reason::DirectoryUnverified;
        };
        match home.try_exists() {
            Ok(false) => Reason::MissingSlot,
            Ok(true) if home.is_dir() => match read_bytes(&home.join("auth.json"), true) {
                Ok(Some(existing)) => {
                    if parse_auth(&existing)
                        .ok()
                        .zip(parse_auth(raw).ok())
                        .is_some_and(|(a, b)| a.owner() == b.owner())
                    {
                        Reason::AlreadyPresent
                    } else {
                        Reason::AliasConflict
                    }
                }
                Ok(None) => self.removed_reason(alias, &home, raw),
                Err(_) => Reason::DirectoryUnverified,
            },
            _ => Reason::DirectoryUnverified,
        }
    }

    /// A fresh isolated restore never overwrites any existing home; an old
    /// home may be reused only with a matching explicit-removal proof.
    pub(crate) fn restore_missing(
        &self,
        guard: &SlotGuard,
        alias: &str,
        raw: &[u8],
        expected: acct_protocol::CodexBackupItemReason,
    ) -> Result<(), RestoreSlotFailure> {
        self.restore_missing_with(
            guard,
            alias,
            raw,
            expected,
            super::platform::require_codex_closed,
        )
    }
    pub(crate) fn restore_missing_with(
        &self,
        guard: &SlotGuard,
        alias: &str,
        raw: &[u8],
        expected: acct_protocol::CodexBackupItemReason,
        require_idle: impl FnOnce() -> Result<(), CoreError>,
    ) -> Result<(), RestoreSlotFailure> {
        self.restore_missing_with_hook(guard, alias, raw, expected, require_idle, || Ok(()))
    }
    fn restore_missing_with_hook(
        &self,
        guard: &SlotGuard,
        alias: &str,
        raw: &[u8],
        expected: acct_protocol::CodexBackupItemReason,
        require_idle: impl FnOnce() -> Result<(), CoreError>,
        before_publish: impl FnOnce() -> Result<(), CoreError>,
    ) -> Result<(), RestoreSlotFailure> {
        use acct_protocol::CodexBackupItemReason as Reason;
        let mut publishing = false;
        let mut blocked_reason = Reason::TargetUnavailable;
        let result = (|| -> Result<(), CoreError> {
            let home = self.home(alias)?;
            if !guard.exclusive
                || guard.desktop.as_ref() != Some(&self.desktop)
                || resolved_root(&self.desktop)? != self.desktop
                || !guard.covers(self, &home, true)
            {
                blocked_reason = Reason::TargetChanged;
                return Err(CoreError::blocked(
                    "The isolated restore is missing its exact shared, registry and slot guard",
                ));
            }
            if !matches!(expected, Reason::MissingSlot | Reason::RemovedSlotVerified)
                || self.backup_restore_reason(alias, raw) != expected
            {
                blocked_reason = Reason::TargetChanged;
                return Err(CoreError::blocked(
                    "The isolated restore target changed; preview the backup again",
                ));
            }
            self.require_independent_grant(&home, raw)?;
            create_private_dir(&self.root)?;
            if expected == Reason::RemovedSlotVerified {
                // Unmanaged native processes do not take our slot lock. On an
                // existing directory, conservatively require positive idle check.
                blocked_reason = Reason::ActiveProcess;
                require_idle()?;
                blocked_reason = Reason::TargetUnavailable;
                let retained = retained::RetainedHome::open(&home)?;
                if self.backup_restore_reason(alias, raw) != expected {
                    blocked_reason = Reason::TargetChanged;
                    return Err(CoreError::blocked(
                        "Removed isolated directory changed; preview again",
                    ));
                }
                retained.verify(&home)?;
                // Exact prior refresh history is already present and unchanged.
                // No existing session/config/refresh file is ever rewritten.
                self.mark_restore_attempt(alias, &home, raw)?;
                retained.verify(&home)?;
                before_publish()?;
                publishing = true;
                let auth = retained.publish(&home, raw)?;
                retained.verify(&home)?;
                retained.verify_auth(&home, &auth, raw)?;
                self.verify_restored_proof(alias, &home, raw)?;
                retained.verify(&home)?;
                retained.verify_auth(&home, &auth, raw)?;
                return Ok(());
            }
            let staged = tempfile::Builder::new()
                .prefix(".restore ")
                .tempdir_in(&self.root)?;
            self.ensure_file_storage(staged.path())?;
            atomic_write(&staged.path().join("auth.json"), raw)?;
            self.save_at(staged.path())?;
            if self.backup_restore_reason(alias, raw) != expected {
                blocked_reason = Reason::TargetChanged;
                return Err(CoreError::blocked(
                    "The isolated account directory already exists",
                ));
            }
            publishing = true;
            rename_new_directory(staged.path(), &home)?;
            let _ = staged.keep();
            Ok(())
        })();
        result.map_err(|_| {
            if publishing {
                RestoreSlotFailure::Unconfirmed
            } else {
                RestoreSlotFailure::BeforeWrite(blocked_reason)
            }
        })
    }

    pub fn import(&self, alias: &str, path: &Path) -> Result<Identity, CoreError> {
        let home = self.home(alias)?;
        let expected = resolved_path(&home.join("auth.json"))?;
        let actual = resolved_path(path)?;
        if !within(&actual, &expected) || !within(&expected, &actual) {
            return Err(CoreError::InvalidArgs("Headless import registers auth.json already in its isolated home. Use Codex login to create independent credentials".into()));
        }
        self.save(alias)
    }

    pub(super) fn require_no_headless_copy(
        &self,
        except_home: Option<&Path>,
        raw: &[u8],
    ) -> Result<(), CoreError> {
        for (_, home) in self.slot_dirs()? {
            if except_home == Some(home.as_path()) {
                continue;
            }
            if let Some(candidate) = read_bytes(&home.join("auth.json"), true)? {
                if same_refresh_grant(raw, &candidate)? {
                    return Err(CoreError::blocked(
                        "This Codex grant is shared with another local profile. Reauthorize an independent isolated credential",
                    ));
                }
            }
        }
        Ok(())
    }

    fn require_independent_grant(&self, home: &Path, raw: &[u8]) -> Result<(), CoreError> {
        self.require_no_headless_copy(Some(home), raw)?;
        if let Some(candidate) = read_bytes(&self.desktop.join("auth.json"), true)? {
            if same_refresh_grant(raw, &candidate)? {
                return Err(CoreError::blocked(
                    "This Codex grant is shared with the desktop login. Reauthorize an independent isolated credential",
                ));
            }
        }
        // The desktop vault is a set of grants eligible for future activation.
        // A headless job must not silently rotate one of those backups either.
        let crypto = PlatformCrypto::default();
        let vault = crate::vault::VaultStore::new(&self.data, &crypto).load()?;
        for candidate in vault.accounts.values() {
            if same_refresh_grant(raw, &candidate.raw()?)? {
                return Err(CoreError::blocked(
                    "This Codex grant is saved for desktop use. Reauthorize an independent isolated credential",
                ));
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn query_native_with(
        &self,
        alias: &str,
        expected_home: &Path,
        runner: impl FnOnce(&Path) -> CodexQuotaEntry,
    ) -> Result<CodexQuotaEntry, CoreError> {
        self.query_native_checked_with(alias, expected_home, None, runner)
    }

    pub(crate) fn query_native_checked_with(
        &self,
        alias: &str,
        expected_home: &Path,
        expected_owner: Option<&str>,
        runner: impl FnOnce(&Path) -> CodexQuotaEntry,
    ) -> Result<CodexQuotaEntry, CoreError> {
        let (home, _lock) = self.acquire_slot(alias, false)?;
        if home != expected_home {
            return Err(CoreError::blocked("The isolated Codex quota home changed"));
        }
        let path = home.join("auth.json");
        let before = read_bytes(&path, false)?.expect("required auth file");
        let owner = parse_auth(&before)?.owner();
        if expected_owner.is_some_and(|expected| expected != owner) {
            return Err(CoreError::blocked(
                "The Codex job's recorded identity no longer matches its quota account",
            ));
        }
        self.require_independent_grant(&home, &before)?;
        let mut grant = self.grant_use(&before)?;
        grant.begin()?;
        let mut result = runner(&home);
        if quota::definitely_not_dispatched(&result) {
            grant.cancel_before_dispatch()?;
            return Ok(result);
        }
        let after = read_bytes(&path, false)?.expect("required auth file");
        if parse_auth(&after)?.owner() != owner {
            return Err(CoreError::blocked(
                "The isolated Codex identity changed during quota query",
            ));
        }
        self.require_independent_grant(&home, &after)?;
        // The actual live RPC proves completion; a cache returned after
        // a failed native invocation does not prove the grant was unchanged
        // on the provider. Keep its fence and expose that limitation.
        let verified = quota::confirmed_live_rpc(&result);
        grant.finish(
            Some(crate::grant_use::Fingerprint::from_codex_auth(&after)?),
            verified,
        )?;
        if !verified && result.error.is_none() {
            result.error = Some(CoreError::RecoveryRequired("The live Codex quota request was not confirmed. Cached evidence is not a new quota result; inspect the original login before retrying this authorization.".into()).error_info());
        }
        // The lock proves the live login, not the author of a historical rollout.
        if result.error.is_none() && result.source == acct_protocol::CodexQuotaSource::LiveRpc {
            result.quota_identity = Some(owner);
        }
        Ok(result)
    }

    fn save_at(&self, home: &Path) -> Result<Identity, CoreError> {
        let raw = read_bytes(&home.join("auth.json"), false)?.expect("required file");
        self.require_independent_grant(home, &raw)?;
        let identity = parse_auth(&raw)?;
        let snapshot = self.refresh_snapshot(home, &raw, false)?;
        atomic_write(&home.join(".acct-refresh.json"), &snapshot)?;
        Ok(identity)
    }

    fn refresh_snapshot(
        &self,
        home: &Path,
        raw: &[u8],
        fresh_login: bool,
    ) -> Result<Vec<u8>, CoreError> {
        let identity = parse_auth(raw)?;
        let snapshot_path = home.join(".acct-refresh.json");
        let mut snapshots: BTreeMap<String, RefreshSnapshot> = read_bytes(&snapshot_path, true)?
            .map(|raw| decode_json(&raw, "headless refresh history"))
            .transpose()?
            .unwrap_or_default();
        let snapshot = RefreshSnapshot {
            refreshed_at: refreshed_at(raw),
            digest: format!("{:x}", Sha256::digest(raw)),
        };
        let owner = identity.owner();
        if !fresh_login
            && snapshots.get(&owner).is_some_and(|old| {
                old.digest != snapshot.digest && snapshot.refreshed_at <= old.refreshed_at
            })
        {
            return Err(CoreError::blocked(
                "This headless account already has a newer or incomparable saved credential version",
            ));
        }
        snapshots.insert(owner, snapshot);
        encode_json(&snapshots)
    }

    pub fn rename(&self, alias: &str, new_alias: &str) -> Result<(), CoreError> {
        let _operation = self.write_lock()?;
        let guard = self.registry_slots_lock(&[alias, new_alias])?;
        let old = self.home(alias)?;
        let new = self.home(new_alias)?;
        if !guard.covers(self, &old, true) || !guard.covers(self, &new, true) || !old.is_dir() {
            return Err(CoreError::blocked(
                "The isolated rename homes changed or disappeared",
            ));
        }
        if old == new {
            return Ok(());
        }
        if new.try_exists()? {
            return Err(CoreError::InvalidArgs(
                "Headless destination already exists".into(),
            ));
        }
        let _jobs = lock_jobs(&self.data)?;
        let jobs_before = load_jobs(&self.data)?;
        let mut jobs = jobs_before.clone();
        let was_default = self
            .default_alias()?
            .is_some_and(|name| same_alias(&name, alias));
        rename_new_directory(&old, &new)?;
        let mut changed = false;
        let old_home = home_string(&old);
        for binding in jobs.values_mut().filter(|binding| {
            binding.provider == AccountProvider::Codex && binding.home_dir == old_home
        }) {
            binding.alias = new_alias.into();
            binding.home_dir = home_string(&new);
            changed = true;
        }
        if changed {
            if let Err(error) = store_jobs(&self.data, &jobs) {
                fs::rename(&new, &old)?;
                return Err(error);
            }
        }
        if was_default {
            if let Err(error) = atomic_write(&self.default_path(), &encode_json(&new_alias)?) {
                fs::rename(&new, &old)?;
                if changed {
                    store_jobs(&self.data, &jobs_before)?;
                }
                return Err(error);
            }
        }
        Ok(())
    }

    pub fn remove(&self, alias: &str) -> Result<(), CoreError> {
        let _operation = self.write_lock()?;
        let guard = self.registry_slots_lock(&[alias])?;
        let home = self.home(alias)?;
        if !guard.covers(self, &home, true) || !home.is_dir() {
            return Err(CoreError::blocked(
                "The isolated removal home changed or disappeared",
            ));
        }
        let auth = home.join("auth.json");
        reject_reparse_or_symlink(&auth)?;
        let has_auth = match fs::metadata(&auth) {
            Ok(meta) if meta.is_file() => true,
            Ok(_) => {
                return Err(CoreError::InvalidConfig(
                    "Headless auth.json must be a regular file".into(),
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => false,
            Err(err) => return Err(err.into()),
        };
        let _jobs = lock_jobs(&self.data)?;
        let mut jobs = load_jobs(&self.data)?;
        let was_default = self
            .default_alias()?
            .is_some_and(|name| same_alias(&name, alias));
        let before = jobs.len();
        let current_home = home_string(&home);
        jobs.retain(|_, binding| {
            binding.provider != AccountProvider::Codex || binding.home_dir != current_home
        });
        if jobs.len() != before {
            store_jobs(&self.data, &jobs)?;
        }
        if has_auth {
            let raw = read_bytes(&auth, false)?.ok_or(CoreError::LoginNoCredential)?;
            self.note_removed(alias, &home, &raw)?;
            if read_bytes(&auth, true)?.as_deref() != Some(raw.as_slice()) {
                return Err(CoreError::blocked(
                    "The isolated credential changed during removal; recheck the account",
                ));
            }
            remove_file(&auth)?;
            self.confirm_removed(alias, &home, &raw)?;
        }
        if was_default {
            remove_file(&self.default_path())?;
        }
        Ok(())
    }

    fn warmup_native(home: &Path, options: &QuotaOptions) -> Result<(), CoreError> {
        let binary = quota::resolve_codex(options.binary.as_deref())
            .map_err(|error| CoreError::ProviderNotStarted(error.to_string()))?;
        let mut command = command_for(binary.as_os_str());
        command.args([
            "exec",
            "--json",
            "-c",
            FILE_AUTH,
            "--skip-git-repo-check",
            "--ephemeral",
            "-s",
            "read-only",
            "Reply OK",
        ]);
        isolated_env(&mut command, home);
        let (success, stdout, _, tree_ok) = process::output_with_stderr_evidenced(
            &mut command,
            "Codex warmup",
            options.timeout_secs,
        )?;
        if success && tree_ok && warmup_turn_completed(&stdout) {
            Ok(())
        } else {
            // Do not return model output or CLI diagnostics. Older binaries
            // unable to supply exec JSON must not be retried automatically.
            Err(CoreError::RecoveryRequired(
                "Codex warmup did not provide a complete successful turn and native tree result. Check the original task and whether the installed Codex version supports exec --json; do not submit another warmup against the uncertain authorization.".into()))
        }
    }

    pub fn warmup(&self, aliases: &[String], options: &QuotaOptions) -> WarmupData {
        let mut options = options.clone();
        options.binary = match quota::resolve_codex(options.binary.as_deref()) {
            Ok(binary) => Some(binary),
            Err(error) => {
                return WarmupData {
                    results: aliases
                        .iter()
                        .map(|alias| WarmupResult {
                            alias: alias.clone(),
                            windows: Default::default(),
                            error: Some(error.error_info()),
                        })
                        .collect(),
                }
            }
        };
        self.warmup_with(
            aliases,
            |home| Self::warmup_native(home, &options),
            |alias, home| quota::query(alias, AccountScope::Headless, home, &options),
        )
    }

    fn warmup_in_locked_home(
        &self,
        alias: &str,
        home: &Path,
        before: Option<&[u8]>,
        runner: impl FnOnce(&Path) -> Result<(), CoreError>,
        query: impl FnOnce(&str, &Path) -> Option<acct_protocol::CodexQuotaEntry>,
    ) -> Result<WarmupResult, CoreError> {
        if let Some(raw) = before {
            self.require_independent_grant(home, raw)?;
        }
        self.ensure_file_storage(home)?;
        let mut grant = before.map(|raw| self.grant_use(raw)).transpose()?;
        if let Some(use_grant) = grant.as_mut() {
            use_grant.begin()?;
        }
        let warmup_error = runner(home).err();
        if let Some(error @ CoreError::ProviderNotStarted(_)) = warmup_error.as_ref() {
            if let Some(use_grant) = grant {
                if read_bytes(&home.join("auth.json"), true)?.as_deref() != before {
                    return Err(CoreError::RecoveryRequired(
                        "The original Codex credential changed before warmup cleanup; retain its authorization fence".into()));
                }
                use_grant.cancel_before_dispatch()?;
            }
            return Ok(WarmupResult {
                alias: alias.into(),
                windows: Default::default(),
                error: Some(error.error_info()),
            });
        }
        let after = read_bytes(&home.join("auth.json"), true)?;
        if let Some(raw) = after.as_deref() {
            self.require_independent_grant(home, raw)?;
            if let Some(old) = before {
                if parse_auth(old)?.owner() != parse_auth(raw)?.owner() {
                    return Err(CoreError::blocked(
                        "The isolated Codex identity changed during warmup; quota was not queried",
                    ));
                }
            }
        } else if before.is_some() {
            return Err(CoreError::blocked(
                "The isolated Codex credential disappeared during warmup; quota was not queried",
            ));
        }
        if let Some(use_grant) = grant {
            let observed = after
                .as_deref()
                .map(crate::grant_use::Fingerprint::from_codex_auth)
                .transpose()?;
            let completed = warmup_error.is_none();
            use_grant.finish(observed, completed)?;
            // Never automatically submit another quota invocation against
            // the prior grant if the actual native warmup was unconfirmed.
            if !completed {
                return Ok(WarmupResult {
                    alias: alias.into(), windows: Default::default(),
                    error: Some(CoreError::RecoveryRequired(format!(
                        "The Codex warmup was not confirmed: {}. Check the original isolated login and warmup result before another provider request; do not retry a possibly superseded authorization.",
                        warmup_error.as_ref().expect("failed warmup has evidence")
                    )).error_info()),
                });
            }
        } else if after.is_some() {
            return Err(CoreError::blocked("The isolated Codex login appeared during warmup; reread the intended identity before querying quota"));
        }
        let mut quota_grant = after
            .as_deref()
            .map(|raw| self.grant_use(raw))
            .transpose()?;
        if let Some(use_grant) = quota_grant.as_mut() {
            use_grant.begin()?;
        }
        let quota = query(alias, home);
        if let Some(use_grant) = quota_grant {
            if quota.as_ref().is_some_and(quota::definitely_not_dispatched) {
                use_grant.cancel_before_dispatch()?;
                return Ok(WarmupResult {
                    alias: alias.into(),
                    windows: Default::default(),
                    error: quota.and_then(|row| row.error),
                });
            }
            let actual = read_bytes(&home.join("auth.json"), false)?.expect("required auth");
            let expected = after
                .as_deref()
                .ok_or_else(|| CoreError::blocked("The queried Codex login was unavailable"))?;
            if parse_auth(&actual)?.owner() != parse_auth(expected)?.owner() {
                return Err(CoreError::RecoveryRequired(
                    "The Codex login changed during warmup quota readback".into(),
                ));
            }
            self.require_independent_grant(home, &actual)?;
            // None is the internal reset workflow's explicit no-query path.
            let verified = quota.as_ref().is_none_or(quota::confirmed_live_rpc);
            use_grant.finish(
                Some(crate::grant_use::Fingerprint::from_codex_auth(&actual)?),
                verified,
            )?;
            if !verified {
                return Ok(WarmupResult{alias:alias.into(),windows:Default::default(),
                    error:Some(CoreError::RecoveryRequired("Warmup completed, but its follow-up quota request was not confirmed; inspect the original login before retrying".into()).error_info())});
            }
        }
        let (windows, quota_error) = match quota {
            Some(row) if row.error.is_none() => (row.windows, None),
            Some(row) => (Default::default(), row.error),
            None => (Default::default(), None),
        };
        Ok(WarmupResult {
            alias: alias.into(),
            windows,
            error: warmup_error.map(|error| error.error_info()).or(quota_error),
        })
    }

    pub fn warmup_with(
        &self,
        aliases: &[String],
        runner: impl Fn(&Path) -> Result<(), CoreError> + Sync,
        query: impl Fn(&str, &Path) -> acct_protocol::CodexQuotaEntry + Sync,
    ) -> WarmupData {
        WarmupData {
            results: crate::parallel::map(aliases, |alias| {
                let work = || {
                    let (home, _lock) = self.acquire_slot(alias, false)?;
                    let before = read_bytes(&home.join("auth.json"), true)?;
                    self.warmup_in_locked_home(alias, &home, before.as_deref(), &runner, |a, h| {
                        Some(query(a, h))
                    })
                };
                work().unwrap_or_else(|error| WarmupResult {
                    alias: alias.clone(),
                    windows: Default::default(),
                    error: Some(error.error_info()),
                })
            }),
        }
    }

    /// A reset-triggered model request is admitted while holding the exact
    /// managed slot lock, including the caller's direct-quota confirmation.
    pub(crate) fn warmup_reset_checked(
        &self,
        alias: &str,
        options: &QuotaOptions,
        admit: impl FnOnce(&str, &str, &SlotGuard) -> Result<bool, CoreError>,
    ) -> Result<Option<WarmupResult>, CoreError> {
        let mut options = options.clone();
        options.binary = Some(quota::resolve_codex(options.binary.as_deref())?);
        self.warmup_reset_with(
            alias,
            admit,
            |home| Self::warmup_native(home, &options),
            |_, _| None, // Do not query quota again after a scheduled dispatch.
        )
    }

    pub(crate) fn warmup_reset_with(
        &self,
        alias: &str,
        admit: impl FnOnce(&str, &str, &SlotGuard) -> Result<bool, CoreError>,
        runner: impl FnOnce(&Path) -> Result<(), CoreError>,
        query: impl FnOnce(&str, &Path) -> Option<acct_protocol::CodexQuotaEntry>,
    ) -> Result<Option<WarmupResult>, CoreError> {
        let (home, slot) = self.acquire_slot(alias, false)?;
        let path = home.join("auth.json");
        let before = read_bytes(&path, true)?
            .ok_or_else(|| CoreError::blocked("The isolated Codex account needs to sign in"))?;
        let identity = parse_auth(&before)?;
        self.require_independent_grant(&home, &before)?;
        if !admit(&identity.owner(), &home_string(&home), &slot)? {
            return Ok(None);
        }
        // External native clients do not obey our lock. If admission observed
        // replacement, do not dispatch against the changed file or home.
        if self.home(alias)? != home
            || read_bytes(&path, true)?.as_deref() != Some(before.as_slice())
        {
            return Err(CoreError::blocked(
                "The isolated Codex login changed during warmup admission",
            ));
        }
        self.warmup_in_locked_home(alias, &home, Some(&before), runner, query)
            .map(Some)
    }

    fn spawn_owned_run(
        command: &mut Command,
        grant: &mut Option<crate::grant_use::GrantUse>,
    ) -> Result<process::OwnedForegroundChild, CoreError> {
        match process::spawn_foreground_owned(command) {
            Ok(child) => Ok(child),
            Err(process::SpawnFailure::NotStarted(error)) => {
                if let Some(use_grant) = grant.take() {
                    use_grant.cancel_before_dispatch()?;
                }
                Err(error.into())
            }
            Err(process::SpawnFailure::Unknown(error)) => {
                if grant.is_some() {
                    Err(CoreError::RecoveryRequired(format!("The Codex native process start was not confirmed: {error}. The prior OAuth grant remains fenced; check the original managed task and authorization before retrying")))
                } else {
                    Err(error.into())
                }
            }
        }
    }

    pub fn run(
        &self,
        target: RunTarget<'_>,
        no_job_bind: bool,
        args: &[OsString],
    ) -> Result<RunResult, CoreError> {
        let (program, args) = args
            .split_first()
            .ok_or_else(|| CoreError::InvalidArgs("A child command is required".into()))?;
        let mut command = command_for(program);
        command.args(args);
        if no_job_bind {
            let PreparedCodexRun {
                home,
                _slot_lease,
                owner,
                mut grant,
            } = self.prepare_run(target, &mut command)?;
            if let Some(use_grant) = grant.as_mut() {
                use_grant.begin()?;
            }
            let mut child = Self::spawn_owned_run(&mut command, &mut grant)?;
            let root = child.wait_root();
            let remaining = child.wait_remaining();
            let status = root.and_then(|status| remaining.map(|()|status)).map_err(|error| if grant.is_some() {
                CoreError::RecoveryRequired(format!("The Codex owned process tree outcome is unknown: {error}. Check the original task and authorization before retrying; the grant remains fenced"))
            } else { error.into() })?;
            let persistence = self
                .finish_run_grant(
                    &home,
                    owner.as_deref(),
                    grant,
                    status.success() && child.positive_completion(),
                )
                .err();
            return Ok(RunResult {
                exit_code: exit_code(status),
                binding_error: None,
                token_persistence_error: persistence,
            });
        }
        self.run_with_output(target, &mut command, io::stdout(), io::stderr())
    }

    fn prepare_run(
        &self,
        target: RunTarget<'_>,
        command: &mut Command,
    ) -> Result<PreparedCodexRun, CoreError> {
        let (alias, binding) = match target {
            RunTarget::Alias("default") => (
                self.default_alias()?.ok_or_else(|| {
                    CoreError::InvalidArgs("No default headless account has been selected".into())
                })?,
                None,
            ),
            RunTarget::Alias(alias) => (alias.to_owned(), None),
            RunTarget::ForJob(id) => {
                let binding = load_jobs(&self.data)?.remove(id).ok_or_else(|| {
                    CoreError::InvalidArgs("No headless account is bound to this job".into())
                })?;
                if binding.provider != AccountProvider::Codex {
                    return Err(CoreError::InvalidArgs(
                        "This job is bound to AGY, not Codex".into(),
                    ));
                }
                (binding.alias.clone(), Some(binding))
            }
        };
        let (home, lock) = self.acquire_slot(&alias, false)?;
        let raw = read_bytes(&home.join("auth.json"), true)?;
        if matches!(target, RunTarget::Alias("default")) && raw.is_none() {
            return Err(CoreError::blocked(
                "The default headless account needs to sign in",
            ));
        }
        let owner = raw
            .as_deref()
            .and_then(|raw| parse_auth(raw).ok())
            .map(|id| id.owner());
        if let Some(binding) = binding.as_ref() {
            if binding.home_dir != home_string(&home) {
                return Err(CoreError::blocked(
                    "Job binding does not match the account's isolated home",
                ));
            }
            if binding.codex_owner.is_none() {
                return Err(CoreError::blocked(
                    "The legacy Codex job has no recorded account identity; confirm its original account manually",
                ));
            }
            if owner.as_ref() != binding.codex_owner.as_ref() {
                return Err(CoreError::blocked(
                    "The Codex job's recorded account does not match the current isolated login",
                ));
            }
        }
        let grant = if let Some(raw) = raw.as_deref() {
            self.require_independent_grant(&home, raw)?;
            Some(self.grant_use(raw)?)
        } else {
            None
        };
        self.ensure_file_storage(&home)?;
        isolated_env(command, &home);
        command.stdin(Stdio::inherit());
        Ok(PreparedCodexRun {
            home,
            _slot_lease: lock,
            owner,
            grant,
        })
    }

    pub(crate) fn run_with_output(
        &self,
        target: RunTarget<'_>,
        command: &mut Command,
        stdout: impl Write,
        stderr: impl Write + Send,
    ) -> Result<RunResult, CoreError> {
        let PreparedCodexRun {
            home,
            _slot_lease,
            owner,
            mut grant,
        } = self.prepare_run(target, command)?;
        if let Some(use_grant) = grant.as_mut() {
            use_grant.begin()?;
        }
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let child = Self::spawn_owned_run(command, &mut grant)?;
        let (code, ids, observed_tree_completed) = capture_started(child, stdout, stderr).map_err(|error| if grant.is_some() {
            CoreError::RecoveryRequired(format!("The Codex child result is unknown: {error}. Check the original task and authorization before retrying; the grant remains fenced"))
        } else { error })?;
        let persistence = self
            .finish_run_grant(
                &home,
                owner.as_deref(),
                grant,
                code == 0 && observed_tree_completed,
            )
            .err();
        let alias = home
            .file_name()
            .and_then(|name| name.to_str())
            .expect("validated alias");
        Ok(RunResult {
            exit_code: code,
            binding_error: (|| {
                if ids.is_empty() { return Ok(()); }
                let owner=owner.as_deref().ok_or_else(||CoreError::blocked("No Codex account identity was available when this job started; its binding was not saved"))?;
                let raw=read_bytes(&home.join("auth.json"),false)?.expect("required file");
                if parse_auth(&raw)?.owner()!=owner { return Err(CoreError::blocked("The Codex account changed during this job; its binding was not saved")); }
                self.require_independent_grant(&home,&raw)?;
                bind_job_entries_with_owner(&self.data,AccountProvider::Codex,alias,&home,None,Some(owner),ids)
            })().err(),
            token_persistence_error: persistence,
        })
    }
}

// The fixed ephemeral request must report its own single complete JSON
// turn. A textual "OK", a job ID, a cached rollout, or root exit zero alone
// cannot justify clearing the original refresh grant. No raw output is
// retained or included in diagnostics.
fn warmup_turn_completed(stdout: &[u8]) -> bool {
    let mut phase = 0;
    for line in stdout
        .split(|b| *b == b'\n')
        .filter(|line| !line.iter().all(u8::is_ascii_whitespace))
    {
        let Ok(event) = serde_json::from_slice::<Value>(line) else {
            return false;
        };
        let Some(kind) = event["type"].as_str() else {
            return false;
        };
        match (phase, kind) {
            (0, "thread.started")
                if event["thread_id"].as_str().is_some_and(|id| !id.is_empty()) =>
            {
                phase = 1
            }
            (1, "turn.started") => phase = 2,
            (2, "item.started" | "item.updated" | "item.completed") => (),
            (2, "turn.completed")
                if event["usage"]["input_tokens"].as_u64().is_some()
                    && event["usage"]["output_tokens"].as_u64().is_some() =>
            {
                phase = 3
            }
            // Additive events may be introduced within a running turn. A
            // failed or duplicate terminal event is never successful.
            (2, other)
                if !matches!(
                    other,
                    "error" | "turn.failed" | "thread.started" | "turn.started" | "turn.completed"
                ) => {}
            _ => return false,
        }
    }
    phase == 3
}

fn capture_started(
    mut child: process::OwnedForegroundChild,
    mut stdout: impl Write,
    mut stderr: impl Write + Send,
) -> Result<(i32, BTreeSet<String>, bool), CoreError> {
    let mut out = child.stdout.take().expect("piped stdout");
    let mut err = child.stderr.take().expect("piped stderr");
    let mut out_capture = Capture::default();
    let mut err_capture = Capture::default();
    let streams = thread::scope(|scope| {
        // `cospan` announces started jobs on stderr, so both streams are inspected.
        let err_capture = &mut err_capture;
        let errors = scope.spawn(move || {
            let result = tee(&mut err, &mut stderr, |data| err_capture.feed(data));
            drop(err);
            result
        });
        let output = tee(&mut out, &mut stdout, |data| out_capture.feed(data));
        drop(out);
        output.and(errors.join().expect("stderr worker"))
    });
    // Even a failed tee must not release the managed home/grant while a
    // previously started native child could still be using its credentials.
    let root = child.wait_root();
    let remaining = child.wait_remaining();
    streams?;
    let status = root?;
    remaining?;
    out_capture.finish();
    err_capture.finish();
    let mut ids = out_capture.ids;
    ids.extend(err_capture.ids);
    Ok((exit_code(status), ids, child.positive_completion()))
}

/// Record job IDs against the account that launched them. Shared by Codex and AGY runs.
pub(crate) fn bind_job_entries(
    data: &Path,
    provider: AccountProvider,
    alias: &str,
    home: &Path,
    identity: Option<(Option<&str>, &str)>,
    ids: BTreeSet<String>,
) -> Result<(), CoreError> {
    bind_job_entries_with_owner(data, provider, alias, home, identity, None, ids)
}

pub(crate) fn bind_job_entries_with_owner(
    data: &Path,
    provider: AccountProvider,
    alias: &str,
    home: &Path,
    identity: Option<(Option<&str>, &str)>,
    codex_owner: Option<&str>,
    ids: BTreeSet<String>,
) -> Result<(), CoreError> {
    if ids.is_empty() {
        return Ok(());
    }
    if provider == AccountProvider::Codex && !valid_codex_owner(codex_owner) {
        return Err(CoreError::blocked(
            "No Codex owner was verified for this job binding",
        ));
    }
    let _lock = lock_jobs(data)?;
    let mut jobs = load_jobs(data)?;
    let created_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
    let home_dir = home_string(home);
    let (sub, credential_id) = identity.map_or((None, None), |(sub, id)| (sub, Some(id)));
    for id in ids {
        if let Some(existing) = jobs.get_mut(&id) {
            let matching_slot = match provider {
                AccountProvider::Codex => {
                    same_alias(&existing.alias, alias)
                        && existing.codex_owner.as_deref() == codex_owner
                }
                AccountProvider::Agy => {
                    credential_id.is_some()
                        && existing.credential_id.as_deref() == credential_id
                        && existing.sub.as_deref().is_none_or(|old| Some(old) == sub)
                }
            };
            if existing.provider != provider || existing.home_dir != home_dir || !matching_slot {
                return Err(CoreError::blocked(format!(
                    "Job {id} is already bound to another account or credential"
                )));
            }
            existing.alias = alias.into();
            existing.sub = sub.map(str::to_owned);
            continue;
        }
        jobs.insert(
            id.clone(),
            JobBinding {
                job_id: id,
                provider,
                alias: alias.into(),
                home_dir: home_dir.clone(),
                sub: sub.map(str::to_owned),
                credential_id: credential_id.map(str::to_owned),
                codex_owner: codex_owner.map(str::to_owned),
                created_at: created_at.clone(),
                // Hints are derived on read so `jobs.json` stays a plain binding table.
                resume_command: None,
                restart_hint: None,
            },
        );
    }
    store_jobs(data, &jobs)
}

#[derive(Serialize, Deserialize)]
struct RefreshSnapshot {
    refreshed_at: DateTime<Utc>,
    digest: String,
}

pub(crate) fn same_alias(left: &str, right: &str) -> bool {
    if cfg!(windows) {
        left.eq_ignore_ascii_case(right)
    } else {
        left == right
    }
}

/// Use a native login in the same private staging profile as the later
/// identity and grant checks. Only the explicit interactive route probes
/// the provider's support for device-code authentication.
pub(crate) fn native_login(
    binary: &Path,
    json: bool,
    home: &Path,
    device_auth: bool,
) -> Result<(), CoreError> {
    if device_auth {
        if json {
            return Err(CoreError::InvalidArgs(
                "Codex device-code login cannot use JSON output".into(),
            ));
        }
        let unsupported = || {
            CoreError::blocked(
            "The selected Codex CLI did not confirm native login --device-auth. Update the CLI on that device and use its interactive device-code login; no browser login was started",
        )
        };
        let mut help = command_for(binary.as_os_str());
        isolated_env(&mut help, home);
        help.current_dir(home).args(["login", "--help"]);
        let (ok, stdout, stderr, tree_ok) =
            process::output_with_stderr_evidenced(&mut help, "Codex device login capability", 5)
                .map_err(|_| unsupported())?;
        let advertised = |raw: &[u8]| {
            String::from_utf8_lossy(raw)
                .lines()
                .any(|line| line.split_ascii_whitespace().next() == Some("--device-auth"))
        };
        if !ok || !tree_ok || !(advertised(&stdout) || advertised(&stderr)) {
            return Err(unsupported());
        }
        eprintln!("Use Codex's device-code instructions in this terminal. Device-code authentication must be enabled for the selected account or workspace. Never share the code; cancel this attempt if the native provider refuses it.");
    }
    let mut command = command_for(binary.as_os_str());
    command.args(["login", "-c", FILE_AUTH]);
    if device_auth {
        command.current_dir(home).arg("--device-auth");
    }
    isolated_env(&mut command, home);
    // Ordinary terminal streams are inherited, never captured or persisted.
    // A failed or cancelled device login is not retried as a browser login.
    login_command(&mut command, json, home)
}

pub(crate) fn login_command(
    command: &mut Command,
    json: bool,
    home: &Path,
) -> Result<(), CoreError> {
    let path = home.join("auth.json");
    let before = read_bytes(&path, true)?;
    login_command_for(command, json)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(raw) = read_bytes(&path, true)?.filter(|raw| Some(raw) != before.as_ref()) {
            parse_auth(&raw)?;
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(CoreError::LoginNoCredential);
        }
        thread::sleep(Duration::from_millis(80));
    }
}

/// A browser launched by the provider can retain the original output handles.
/// Desktop logins must wait only for the provider, never for the browser to close.
pub(crate) fn login_command_for(command: &mut Command, json: bool) -> Result<(), CoreError> {
    if json {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
        }
        // Do not expose authorization URLs or codes through the JSON channel.
        command.stdout(Stdio::null()).stderr(Stdio::null());
    }
    let status = command
        .status()
        .map_err(|_| CoreError::LoginProviderStartFailed)?;
    if status.success() {
        Ok(())
    } else {
        Err(CoreError::LoginProviderExit)
    }
}

pub(crate) fn exit_code(status: ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or_default())
    }
    #[cfg(windows)]
    {
        status.code().unwrap_or(1)
    }
}

pub(crate) fn lock_jobs(data: &Path) -> Result<OperationLock, CoreError> {
    let start = Instant::now();
    loop {
        match OperationLock::at(data, "jobs.lock") {
            Err(CoreError::PreflightBlocked { .. }) if start.elapsed() < Duration::from_secs(2) => {
                thread::sleep(Duration::from_millis(10))
            }
            result => return result,
        }
    }
}

pub(crate) fn load_jobs(data: &Path) -> Result<BTreeMap<String, JobBinding>, CoreError> {
    read_bytes(&data.join("jobs.json"), true)?
        .map(|raw| decode_json(&raw, "job bindings"))
        .transpose()
        .map(|jobs| jobs.unwrap_or_default())
}

pub(crate) fn store_jobs(
    data: &Path,
    jobs: &BTreeMap<String, JobBinding>,
) -> Result<(), CoreError> {
    atomic_write(&data.join("jobs.json"), &encode_json(jobs)?)
}

pub fn list_jobs(
    data: &Path,
    limit: Option<usize>,
) -> Result<acct_protocol::JobsListData, CoreError> {
    let mut bindings = sorted_bindings(load_jobs(data)?);
    if let Some(limit) = limit {
        bindings.truncate(limit);
    }
    Ok(acct_protocol::JobsListData {
        bindings: bindings.into_iter().map(with_hints).collect(),
    })
}

/// Job and conversation IDs are pasted into shell commands, so only a conservative
/// token survives validation; anything else yields no synthesized command at all.
pub(crate) fn is_safe_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

fn valid_codex_owner(owner: Option<&str>) -> bool {
    owner.is_some_and(|id| {
        id.len() == 64
            && id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

/// Commands that reattach a bound job inside its original isolated home. `None` when the
/// job ID cannot be quoted safely into a command line, or when no command can actually
/// restore the conversation.
pub fn resume_command(binding: &JobBinding) -> Option<String> {
    let id = &binding.job_id;
    if !is_safe_session_id(id) {
        return None;
    }
    match binding.provider {
        // Cospan 0.2.4+ inherits CODEX_HOME from acct. It removed its account flag.
        // The continue subcommand still needs a prompt.
        // `--wait` keeps the job attached: a detached continue prints `Job ... started`
        // instead of `[cospan] job ... started`, so the binding capture misses it and
        // cospan releases the job locks early.
        AccountProvider::Codex if valid_codex_owner(binding.codex_owner.as_deref()) => {
            Some(format!(
                "acct run codex --for-job {id} -- cospan continue --id {id} --wait --prompt \"Continue\""
            ))
        }
        // An AGY job can only be reopened by its conversation ID (`agy --conversation`,
        // surfaced by `acct status`); `acct run agy --for-job <id> -- agy` would just
        // start a blank session, so no resume command is offered.
        AccountProvider::Codex | AccountProvider::Agy => None,
    }
}

/// A job started in one isolated home cannot continue in another, so moving it to a
/// different account always needs a fresh `cospan restart` rather than `continue`.
/// Codex restarts relaunch through `acct`'s selected slot and inherit that home, which
/// needs a real alias: a `<ALT_ALIAS>` placeholder would be read as a shell redirection.
pub fn restart_hint(binding: &JobBinding, alternative: Option<&str>) -> Option<String> {
    let id = &binding.job_id;
    if !is_safe_session_id(id) || alternative.is_some_and(|alias| validate_alias(alias).is_err()) {
        return None;
    }
    match (binding.provider, alternative) {
        (AccountProvider::Codex, Some(alias))
            if valid_codex_owner(binding.codex_owner.as_deref()) =>
        {
            Some(format!("acct run codex {alias} -- cospan restart {id}"))
        }
        (AccountProvider::Agy, Some(alias)) => Some(format!("acct run agy {alias} -- agy")),
        _ => None,
    }
}

fn with_hints(mut binding: JobBinding) -> JobBinding {
    binding.resume_command = resume_command(&binding);
    binding.restart_hint = restart_hint(&binding, None);
    binding
}

pub(crate) fn sorted_bindings(jobs: BTreeMap<String, JobBinding>) -> Vec<JobBinding> {
    let mut bindings: Vec<_> = jobs.into_values().collect();
    sort_bindings(&mut bindings);
    bindings
}

fn sort_bindings(bindings: &mut [JobBinding]) {
    bindings.sort_by(|a, b| {
        let time = |binding: &JobBinding| DateTime::parse_from_rfc3339(&binding.created_at).ok();
        time(b).cmp(&time(a)).then_with(|| a.job_id.cmp(&b.job_id))
    });
}

/// Plan how to resume one bound job, querying only the provider that owns it.
pub fn jobs_resume(
    paths: &Paths,
    job_id: &str,
    offline: bool,
    timeout_secs: u64,
) -> Result<JobResumePlan, CoreError> {
    let binding = load_jobs(&paths.data_dir)?
        .remove(job_id)
        .ok_or_else(|| CoreError::InvalidArgs("No job binding matches this job ID".into()))?;
    // Bind maintenance protection to the exact in-memory job being planned,
    // never to a separately read roster or a guessed provider. Offline plans
    // do not run a native provider or acquire its maintenance gate.
    let _managed = if offline {
        None
    } else {
        use acct_protocol::maintenance_cli::CliTool;
        Some(crate::maintenance_cli::managed_run_guard(
            paths,
            match binding.provider {
                AccountProvider::Codex => CliTool::Codex,
                AccountProvider::Agy => CliTool::Agy,
            },
        )?)
    };
    let (codex, agy) = match binding.provider {
        AccountProvider::Codex => (
            codex_slots_for_job(paths, &binding, offline, timeout_secs)?,
            Vec::new(),
        ),
        AccountProvider::Agy => (
            Vec::new(),
            if offline {
                // `--offline` must never shell out to `agy usage` or lock the vault.
                crate::agy::quota::offline_entries(paths)?
            } else {
                crate::agy::quota::query_for_job(paths, &binding, offline, timeout_secs)?
            },
        ),
    };
    let job_agy = bound_agy_quota(&binding, &agy, offline);
    let verified = if binding.provider == AccountProvider::Codex {
        codex_binding_matches(Headless::from_paths(paths).ok().as_ref(), &binding)
    } else {
        binding_verifier(paths, offline)(&binding)
    };
    build_wakeup_plan_with_job_agy(vec![binding], &codex, &agy, &job_agy, |_| verified)
        .jobs
        .pop()
        .ok_or_else(|| CoreError::InvalidConfig("Wakeup plan lost its job binding".into()))
}

/// Plan which jobs can resume now, which accounts are usable, and when the rest reset.
pub fn wakeup_plan(
    paths: &Paths,
    offline: bool,
    timeout_secs: u64,
) -> Result<WakeupPlanData, CoreError> {
    let jobs: Vec<JobBinding> = load_jobs(&paths.data_dir)?.into_values().collect();
    let options = QuotaOptions {
        binary: None,
        offline,
        timeout_secs,
    };
    let slots = Headless::from_paths(paths)?.registered_slots()?;
    let codex = crate::parallel::map(&slots, |(alias, home)| {
        quota::query_managed(paths, alias, AccountScope::Headless, home, &options)
    });
    let (agy, job_agy) = if offline {
        // `--offline` must never shell out to `agy usage`, lock the vault, or create the
        // data directory, and an unrelated AGY pending transaction or unreadable vault
        // must not sink the Codex results.
        (
            crate::agy::quota::offline_entries(paths).unwrap_or_default(),
            BTreeMap::new(),
        )
    } else {
        crate::agy::quota::query_all_with_jobs(paths, &jobs, timeout_secs)?
    };
    Ok(build_wakeup_plan_with_job_agy(
        jobs,
        &codex,
        &agy,
        &job_agy,
        binding_verifier(paths, offline),
    ))
}

/// The per-binding check a plan uses before it trusts a slot. Codex bindings are matched
/// by their exact home, so only AGY needs the vault: a pending transaction or an
/// unreadable vault leaves every AGY binding unverified instead of failing the plan.
/// `--offline` never locks the vault or creates the data directory, and an offline AGY
/// slot is unavailable anyway, so every AGY binding stays unverified there.
fn binding_verifier(paths: &Paths, offline: bool) -> impl Fn(&JobBinding) -> bool {
    let configured_root = paths.agy_homes_dir();
    let resolved = if offline {
        None
    } else {
        let store = crate::agy::slots::AgyStore::new(paths);
        store
            .lock_clear()
            .ok()
            .zip(
                reject_reparse_or_symlink(&configured_root)
                    .ok()
                    .and_then(|()| configured_root.canonicalize().ok()),
            )
            .and_then(|(_lock, root)| store.load().ok().map(|vault| (vault, root)))
    };
    let codex = Headless::from_paths(paths).ok();
    move |binding: &JobBinding| {
        if binding.provider == AccountProvider::Codex {
            return codex_binding_matches(codex.as_ref(), binding);
        }
        resolved.as_ref().is_some_and(|(vault, root)| {
            crate::agy::slots::resolve_for_job_binding(vault, binding, &configured_root, root)
                .is_ok()
        })
    }
}

fn codex_binding_matches(headless: Option<&Headless>, binding: &JobBinding) -> bool {
    let Some(expected) = binding.codex_owner.as_deref() else {
        return false;
    };
    headless
        .and_then(|h| h.home(&binding.alias).ok())
        .filter(|home| home_string(home) == binding.home_dir)
        .and_then(|home| read_bytes(&home.join("auth.json"), true).ok().flatten())
        .and_then(|raw| parse_auth(&raw).ok())
        .is_some_and(|id| id.owner() == expected)
}

/// Query the bound Codex slot first and only pay for other slots when it cannot run.
fn codex_slots_for_job(
    paths: &Paths,
    binding: &JobBinding,
    offline: bool,
    timeout_secs: u64,
) -> Result<Vec<CodexQuotaEntry>, CoreError> {
    if binding.home_dir.is_empty()
        || !codex_binding_matches(Headless::from_paths(paths).ok().as_ref(), binding)
    {
        return Ok(vec![unbound_codex_entry(binding)]);
    }
    let options = QuotaOptions {
        binary: None,
        offline,
        timeout_secs,
    };
    let slots = Headless::from_paths(paths)?.registered_slots()?;
    let bound_slot = slots.iter().find(|(alias, home)| {
        same_alias(alias, &binding.alias) && home_string(home) == binding.home_dir
    });
    // A renamed, moved, or deleted slot no longer owns this job, so its quota says
    // nothing about the job; report the binding as unavailable instead.
    let bound = match bound_slot {
        Some((alias, home)) => quota::query_managed_checked(
            paths,
            alias,
            AccountScope::Headless,
            home,
            &options,
            binding.codex_owner.as_deref(),
        ),
        None => unbound_codex_entry(binding),
    };
    if codex_account(&bound).available {
        return Ok(vec![bound]);
    }
    let mut entries = vec![bound];
    let alternatives: Vec<_> = slots
        .iter()
        .filter(|(_, home)| bound_slot.is_none_or(|(_, bound_home)| bound_home != home))
        .collect();
    entries.extend(crate::parallel::map(&alternatives, |(alias, home)| {
        quota::query_managed(paths, alias, AccountScope::Headless, home, &options)
    }));
    Ok(entries)
}

/// Placeholder quota entry for a binding whose isolated home no longer exists.
fn unbound_codex_entry(binding: &JobBinding) -> CodexQuotaEntry {
    CodexQuotaEntry {
        alias: binding.alias.clone(),
        quota_identity: None,
        scope: AccountScope::Headless,
        codex_home: binding.home_dir.clone(),
        email: None,
        plan: None,
        source: CodexQuotaSource::RolloutCache,
        snapshot_at: None,
        ordinary_usage_allowed: None,
        rate_limit_reset_credits: None,
        windows: Default::default(),
        fallback_reason: None,
        error: Some(
            CoreError::blocked("The bound headless account no longer owns this job's home")
                .error_info(),
        ),
    }
}

/// Build a plan from already-collected bindings and account-level quota.
pub fn build_wakeup_plan_from(
    jobs: Vec<JobBinding>,
    codex: &[CodexQuotaEntry],
    agy: &[AgyQuotaEntry],
    binding_verified: impl Fn(&JobBinding) -> bool,
) -> WakeupPlanData {
    build_wakeup_plan_with_job_agy(jobs, codex, agy, &BTreeMap::new(), binding_verified)
}

/// Build a plan from already-collected bindings and quota, keeping the decision logic
/// free of subprocesses so it can be tested deterministically. `binding_verified`
/// reports whether a binding still owns the credential and home it was recorded with.
/// `job_agy` holds the quota of the exact credential an AGY job is bound to, which the
/// account-level entries cannot express when the account has several slots.
pub(crate) fn build_wakeup_plan_with_job_agy(
    jobs: Vec<JobBinding>,
    codex: &[CodexQuotaEntry],
    agy: &[AgyQuotaEntry],
    job_agy: &BTreeMap<String, AgyQuotaEntry>,
    binding_verified: impl Fn(&JobBinding) -> bool,
) -> WakeupPlanData {
    let mut bindings = jobs;
    sort_bindings(&mut bindings);
    let accounts: Vec<_> = codex
        .iter()
        .map(codex_account)
        .chain(agy.iter().map(agy_account))
        .collect();
    let jobs: Vec<_> = bindings
        .iter()
        .map(|binding| {
            job_plan(
                binding,
                codex,
                &accounts,
                job_agy,
                binding_verified(binding),
            )
        })
        .collect();
    let mut earliest: Option<(u64, Option<String>)> = None;
    for job in &jobs {
        if let Some(wait) = job.wait_secs {
            note_earliest(&mut earliest, wait, &job.earliest_reset_at);
        }
    }
    if earliest.is_none() {
        // Without jobs, report when the first blocked account frees up again.
        for account in accounts.iter().filter(|account| !account.available) {
            if let Some(wait) = account.reset_in_secs {
                note_earliest(&mut earliest, wait, &account.reset_at);
            }
        }
    }
    let (wait_secs, earliest_reset_at) =
        earliest.map_or((None, None), |(wait, at)| (Some(wait), at));
    WakeupPlanData {
        jobs,
        accounts,
        earliest_reset_at,
        wait_secs,
    }
}

fn job_plan(
    binding: &JobBinding,
    codex: &[CodexQuotaEntry],
    accounts: &[WakeupAccountStatus],
    job_agy: &BTreeMap<String, AgyQuotaEntry>,
    verified: bool,
) -> JobResumePlan {
    let codex_confirmed =
        binding.provider != AccountProvider::Codex || (verified && binding.codex_owner.is_some());
    let alternative = if codex_confirmed {
        best_alternative(binding, accounts)
    } else {
        None
    };
    let bound = bound_status(binding, codex, job_agy, verified);
    let available = bound.as_ref().is_some_and(|account| account.available);
    // A blocked job may only promise its own slot's reset: another slot's window says
    // nothing about when this credential frees up again.
    let (earliest_reset_at, wait_secs) = if available {
        (None, Some(0))
    } else {
        bound.as_ref().map_or((None, None), |account| {
            (account.reset_at.clone(), account.reset_in_secs)
        })
    };
    JobResumePlan {
        job_id: binding.job_id.clone(),
        provider: binding.provider,
        alias: binding.alias.clone(),
        home_dir: binding.home_dir.clone(),
        created_at: binding.created_at.clone(),
        slot_available: available,
        remaining_pct: bound.as_ref().and_then(|account| account.remaining_pct),
        earliest_reset_at,
        wait_secs,
        resume_command: if codex_confirmed {
            resume_command(binding).unwrap_or_default()
        } else {
            String::new()
        },
        restart_hint: restart_hint(binding, alternative.as_deref()),
        alternative_alias: alternative,
    }
}

/// The status of the exact slot a job is bound to. A moved, renamed, or revoked binding
/// never borrows a same-named account's quota, so an unverifiable binding has none.
fn bound_status(
    binding: &JobBinding,
    codex: &[CodexQuotaEntry],
    job_agy: &BTreeMap<String, AgyQuotaEntry>,
    verified: bool,
) -> Option<WakeupAccountStatus> {
    if !verified {
        return None;
    }
    match binding.provider {
        // `acct run codex --for-job` requires the exact isolated home, so planning must
        // match on it too instead of trusting a recycled alias.
        AccountProvider::Codex => codex
            .iter()
            .find(|entry| {
                !binding.home_dir.is_empty()
                    && same_alias(&entry.alias, &binding.alias)
                    && entry.codex_home == binding.home_dir
                    && binding.codex_owner.is_some()
                    && entry
                        .quota_identity
                        .as_ref()
                        .is_none_or(|id| Some(id) == binding.codex_owner.as_ref())
            })
            .map(codex_account),
        // Only the bound credential counts: a job on an exhausted slot must never borrow
        // the quota its account reports for a healthy preferred slot. Without an entry
        // for this exact job the slot stays unknown, and `plan.accounts` keeps the
        // account-level summary.
        AccountProvider::Agy => job_agy.get(&binding.job_id).map(agy_account),
    }
}

/// The bound credential's own quota, keyed by job. `query_for_job` puts the bound
/// credential first, so a plan never reads the account's preferred slot instead.
/// `--offline` reads no credential, so the plan keeps the account-level status.
fn bound_agy_quota(
    binding: &JobBinding,
    agy: &[AgyQuotaEntry],
    offline: bool,
) -> BTreeMap<String, AgyQuotaEntry> {
    if offline || binding.provider != AccountProvider::Agy {
        return BTreeMap::new();
    }
    agy.first()
        .map(|entry| BTreeMap::from([(binding.job_id.clone(), entry.clone())]))
        .unwrap_or_default()
}

fn note_earliest(earliest: &mut Option<(u64, Option<String>)>, wait: u64, at: &Option<String>) {
    if earliest.as_ref().is_none_or(|(best, _)| wait < *best) {
        *earliest = Some((wait, at.clone()));
    }
}

fn best_alternative(binding: &JobBinding, accounts: &[WakeupAccountStatus]) -> Option<String> {
    // Only a usable account can take the job over; a blocked one would just fail again.
    accounts
        .iter()
        .filter(|account| {
            account.provider == binding.provider
                && account.available
                && !same_alias(&account.alias, &binding.alias)
        })
        .max_by(|a, b| {
            a.remaining_pct
                .unwrap_or(0.0)
                .total_cmp(&b.remaining_pct.unwrap_or(0.0))
                .then_with(|| b.alias.cmp(&a.alias))
        })
        .map(|account| account.alias.clone())
}

fn codex_account(entry: &CodexQuotaEntry) -> WakeupAccountStatus {
    let windows = [&entry.windows.five_hour, &entry.windows.seven_day]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    let blocked = entry.error.is_some() || entry.ordinary_usage_allowed == Some(false);
    let (available, remaining_pct) = availability(&windows, blocked);
    let (reset_at, reset_in_secs) = if entry.error.is_some() {
        (None, None)
    } else {
        reset_window(&windows, !available)
    };
    WakeupAccountStatus {
        provider: AccountProvider::Codex,
        alias: entry.alias.clone(),
        scope: Some(entry.scope),
        available,
        remaining_pct,
        reset_at,
        reset_in_secs,
        error: entry.error.as_ref().map(|error| error.message.clone()),
    }
}

fn agy_account(entry: &AgyQuotaEntry) -> WakeupAccountStatus {
    let mut windows = windows_of([&entry.buckets.gemini_5h, &entry.buckets.gemini_weekly]);
    if windows.is_empty() {
        windows = windows_of([
            &entry.buckets.third_party_5h,
            &entry.buckets.third_party_weekly,
        ]);
    }
    let (available, remaining_pct) = availability(&windows, entry.error.is_some());
    let (reset_at, reset_in_secs) = if entry.error.is_some() {
        (None, None)
    } else {
        reset_window(&windows, !available)
    };
    WakeupAccountStatus {
        provider: AccountProvider::Agy,
        alias: entry.alias.clone(),
        scope: None,
        available,
        remaining_pct,
        reset_at,
        reset_in_secs,
        error: entry.error.as_ref().map(|error| error.message.clone()),
    }
}

fn windows_of<const N: usize>(slots: [&Option<QuotaWindow>; N]) -> Vec<&QuotaWindow> {
    slots.into_iter().flatten().collect()
}

fn availability(windows: &[&QuotaWindow], blocked: bool) -> (bool, Option<f64>) {
    let available =
        !blocked && !windows.is_empty() && windows.iter().all(|w| w.remaining_pct > 0.0);
    // Report the window that gates the account first, so an exhausted 5h window is
    // never masked by an untouched weekly one.
    let remaining_pct = windows.first().map(|w| w.remaining_pct);
    (available, remaining_pct)
}

/// When an unavailable account frees up: the latest reset among its exhausted windows,
/// since an earlier reset alone leaves another exhausted window still gating it. An
/// exhausted window without any reset time hides when the slot actually clears, so the
/// account then has no trustworthy reset at all; neither does one with no exhausted
/// window.
fn reset_window(windows: &[&QuotaWindow], unavailable: bool) -> (Option<String>, Option<u64>) {
    if !unavailable {
        return (None, None);
    }
    let exhausted: Vec<_> = windows
        .iter()
        .copied()
        .filter(|window| window.remaining_pct <= 0.0)
        .collect();
    if exhausted.is_empty()
        || exhausted
            .iter()
            .any(|window| window.reset_at.is_none() && window.reset_in_secs.is_none())
    {
        return (None, None);
    }
    exhausted
        .into_iter()
        .max_by_key(|window| window.reset_in_secs.unwrap_or(u64::MAX))
        .map_or((None, None), |window| {
            (window.reset_at.clone(), window.reset_in_secs)
        })
}

pub(crate) fn tee(
    input: &mut impl Read,
    output: &mut impl Write,
    mut inspect: impl FnMut(&[u8]),
) -> io::Result<()> {
    let mut buf = [0; 8192];
    let mut write_error = None;
    loop {
        let count = match input.read(&mut buf) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if count == 0 {
            return write_error.map_or(Ok(()), Err);
        }
        let data = &buf[..count];
        if write_error.is_none() {
            write_error = output.write_all(data).and_then(|()| output.flush()).err();
        }
        inspect(data);
    }
}

#[derive(Default)]
pub(crate) struct Capture {
    line: Vec<u8>,
    truncated: bool,
    pub(crate) ids: BTreeSet<String>,
}

impl Capture {
    pub(crate) fn feed(&mut self, bytes: &[u8]) {
        self.feed_with(bytes, true, |_| {});
    }

    pub(crate) fn feed_with(&mut self, bytes: &[u8], bind: bool, mut observe: impl FnMut(&str)) {
        for segment in bytes.split_inclusive(|&byte| byte == b'\n') {
            // Bound only the parser; all bytes are forwarded to the caller.
            if self.line.len() + segment.len() > 64 * 1024 {
                self.truncated = true;
            }
            if !self.truncated {
                self.line.extend_from_slice(segment);
            }
            if segment.ends_with(b"\n") {
                if !self.truncated {
                    if let Ok(line) = std::str::from_utf8(&self.line) {
                        observe(line.trim_end());
                    }
                }
                if bind {
                    self.finish();
                } else {
                    self.line.clear();
                    self.truncated = false;
                }
            }
        }
    }

    pub(crate) fn finish(&mut self) {
        if !self.truncated {
            if let Ok(line) = std::str::from_utf8(&self.line) {
                if let Some(id) = job_id(line.trim()) {
                    self.ids.insert(id);
                }
            }
        }
        self.line.clear();
        self.truncated = false;
    }
}

fn job_id(line: &str) -> Option<String> {
    let words: Vec<_> = line.split_ascii_whitespace().collect();
    let text_id = match words.as_slice() {
        ["[cospan]", "job", id, "started", ..] | ["Restarted", _, "as", "new", "job", id, ..] => {
            Some(*id)
        }
        _ => None,
    };
    let id = text_id.map(str::to_owned).or_else(|| {
        serde_json::from_str::<Value>(line).ok()?["job_id"]
            .as_str()
            .map(str::to_owned)
    })?;
    (!id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
    .then_some(id)
}
