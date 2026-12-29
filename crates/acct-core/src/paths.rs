use std::{env, path::PathBuf};

use crate::CoreError;

#[derive(Debug, Clone, Default)]
pub struct PathOverrides {
    pub data_dir: Option<PathBuf>,
    pub codex_home: Option<PathBuf>,
    pub config: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct Paths {
    pub data_dir: PathBuf,
    pub codex_desktop_home: PathBuf,
    pub codex_accounts_root: PathBuf,
    pub pi_agent_dir: PathBuf,
    pub config: Option<PathBuf>,
    /// `Antigravity/app_storage.json`, resolved only from the real user environment.
    pub agy_app_storage: Option<PathBuf>,
}

impl Paths {
    pub fn resolve(overrides: PathOverrides) -> Result<Self, CoreError> {
        let raw_home = env::home_dir().ok_or_else(|| {
            CoreError::InvalidConfig("Cannot determine the user home directory".into())
        })?;
        let home = raw_home.canonicalize()?;
        #[cfg(windows)]
        let (data_dir, codex_home, config, agy_app_storage) = {
            for dir in overrides.data_dir.iter().chain(&overrides.codex_home) {
                acct_path_guard::check_parent(dir).map_err(crate::vault::path_error)?;
            }
            let data_dir = match overrides.data_dir {
                Some(path) => path,
                None => env::var_os("LOCALAPPDATA")
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from)
                    .ok_or_else(|| CoreError::InvalidConfig("LOCALAPPDATA is unset".into()))?
                    .join("AccountSwitcher"),
            };
            let app_storage = env::var_os("APPDATA")
                .filter(|value| !value.is_empty())
                .map(|base| {
                    PathBuf::from(base)
                        .join("Antigravity")
                        .join("app_storage.json")
                });
            (
                data_dir,
                overrides.codex_home,
                overrides.config,
                app_storage,
            )
        };
        #[cfg(unix)]
        let (data_dir, codex_home, config, agy_app_storage) = (
            overrides
                .data_dir
                .unwrap_or_else(|| home.join(".local/share/account-switcher")),
            overrides.codex_home,
            overrides.config,
            Some(
                env::var_os("XDG_CONFIG_HOME")
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from)
                    .filter(|path| path.is_absolute())
                    .unwrap_or_else(|| home.join(".config"))
                    .join("Antigravity")
                    .join("app_storage.json"),
            ),
        );
        Ok(Self::from_dirs(home, data_dir, codex_home, config)
            .with_agy_app_storage(agy_app_storage))
    }

    /// Independent provider reads must establish a valid common profile/data
    /// root, but a selected Codex home is not a prerequisite for AGY. Preserve
    /// the exact override even when unusable; never read the default Codex
    /// home as a substitute. This resolution and all checks are read-only.
    pub fn resolve_independent(
        mut overrides: PathOverrides,
        codex_requested: bool,
    ) -> Result<(Self, bool), CoreError> {
        let selected_codex = overrides.codex_home.take();
        // The old resolver still establishes the common profile, data and
        // annotations scope. Omitting the Codex override here does not read
        // its default directory; the selected path is restored before dispatch.
        let mut paths = Self::resolve(overrides)?;
        let profile = paths
            .codex_accounts_root
            .parent()
            .ok_or_else(|| CoreError::InvalidConfig("Missing user profile directory".into()))?;
        if !std::fs::metadata(profile)?.is_dir() {
            return Err(CoreError::InvalidConfig(
                "User profile is not a directory".into(),
            ));
        }
        paths.data_dir = checked_read_root(&paths.data_dir)?;
        if let Some(path) = selected_codex {
            paths.codex_desktop_home = path;
        }
        if !codex_requested {
            // Do not canonicalize, inspect, or otherwise touch the unrelated
            // Codex override for a provider-scoped AGY read.
            return Ok((paths, false));
        }
        #[cfg(windows)]
        let selected = acct_path_guard::check_parent(&paths.codex_desktop_home)
            .map_err(crate::vault::path_error)
            .and_then(|_| checked_read_root(&paths.codex_desktop_home));
        #[cfg(not(windows))]
        let selected = checked_read_root(&paths.codex_desktop_home);
        match selected {
            Ok(home) => {
                paths.codex_desktop_home = home;
                Ok((paths, false))
            }
            Err(_) => Ok((paths, true)),
        }
    }

    pub fn from_dirs(
        home: PathBuf,
        data_dir: PathBuf,
        codex_home: Option<PathBuf>,
        config: Option<PathBuf>,
    ) -> Self {
        // Resolve only directory roots. Keep the suffix of each managed file
        // visible to the shared guard, including an explicit annotations path.
        #[cfg(windows)]
        let (home, data_dir, codex_home, config) = {
            use crate::vault::mounted_root;
            let config = config.map(|path| {
                // A custom annotation file may be under a mounted data or user root.
                // Never resolve the untrusted suffix, including the filename.
                for base in [&data_dir, &home] {
                    if base.is_absolute() {
                        if let Some(suffix) = acct_path_guard::windows_strip_prefix(&path, base) {
                            if suffix
                                .components()
                                .all(|part| matches!(part, std::path::Component::Normal(_)))
                            {
                                return mounted_root(base).join(suffix);
                            }
                        }
                    }
                }
                path
            });
            (
                mounted_root(&home),
                mounted_root(&data_dir),
                codex_home.map(|dir| mounted_root(&dir)),
                config,
            )
        };
        Self {
            data_dir,
            codex_desktop_home: codex_home.unwrap_or_else(|| home.join(".codex")),
            codex_accounts_root: home.join(".codex-accounts"),
            pi_agent_dir: home.join(".pi/agent"),
            config,
            agy_app_storage: None,
        }
    }

    /// AGY's desktop onboarding state, or `None` when the platform has no such file.
    pub fn agy_app_storage_path(&self) -> Option<PathBuf> {
        self.agy_app_storage.clone()
    }

    /// Redirect AGY app storage for an isolated run, or opt out with `None`.
    pub fn with_agy_app_storage(mut self, path: Option<PathBuf>) -> Self {
        self.agy_app_storage = path;
        self
    }

    pub(crate) fn gemini_dir(&self) -> PathBuf {
        self.codex_accounts_root.with_file_name(".gemini")
    }

    /// Prepare the existing account directory for an explicit, new local peer role.
    /// The peer library owns and validates its separate private child directory.
    pub fn prepare_peer_storage(&self) -> Result<(), CoreError> {
        if self.data_dir.exists() {
            crate::vault::reject_reparse_or_symlink(&self.data_dir)?;
            if !self.data_dir.is_dir() {
                return Err(CoreError::InvalidConfig(
                    "Account data directory is not a directory".into(),
                ));
            }
            Ok(())
        } else {
            crate::vault::create_private_dir(&self.data_dir)
        }
    }

    /// Isolated AGY homes used by `acct run agy` and job bindings.
    pub fn agy_homes_dir(&self) -> PathBuf {
        self.data_dir.join("agy-homes")
    }
}

fn checked_read_root(path: &std::path::Path) -> Result<PathBuf, CoreError> {
    let resolved = crate::vault::resolved_root(path)?;
    match std::fs::metadata(&resolved) {
        Ok(meta) if !meta.is_dir() => Err(CoreError::InvalidConfig(
            "Managed data or home path is not a directory".into(),
        )),
        Ok(_) => Ok(resolved),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(resolved),
        Err(error) => Err(error.into()),
    }
}

// Resolve operating-system user identity independently of mutable HOME/USERPROFILE.
#[cfg(windows)]
struct ProfileToken(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl ProfileToken {
    fn open(access: u32) -> Result<Self, CoreError> {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut token = std::ptr::null_mut();
        // SAFETY: current process pseudohandle and a valid writable token output.
        if unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut token) } == 0 {
            return Err(CoreError::blocked(
                "Cannot resolve the OS user profile directory",
            ));
        }
        Ok(Self(token))
    }
}

#[cfg(windows)]
impl Drop for ProfileToken {
    fn drop(&mut self) {
        // SAFETY: this owns the real token handle returned by OpenProcessToken.
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
    }
}

#[cfg(windows)]
pub(crate) fn known_folder(id: windows_sys::core::GUID) -> Result<PathBuf, CoreError> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};
    use windows_sys::Win32::Security::{TOKEN_IMPERSONATE, TOKEN_QUERY};
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHGetKnownFolderPath(
            id: *const windows_sys::core::GUID,
            flags: u32,
            token: *mut std::ffi::c_void,
            path: *mut *mut u16,
        ) -> i32;
    }
    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoTaskMemFree(ptr: *mut std::ffi::c_void);
    }
    // Explicit actual user token instead of the default environment-derived
    // shell context. A redirected known folder remains a real known folder.
    let token = ProfileToken::open(TOKEN_QUERY | TOKEN_IMPERSONATE)?;
    let mut raw = std::ptr::null_mut();
    // SAFETY: actual token remains valid, returned path is owned by COM and
    // interpreted as a NUL-terminated WCHAR buffer only after success.
    unsafe {
        let result = SHGetKnownFolderPath(&id, 0, token.0, &mut raw);
        if result < 0 || raw.is_null() {
            if !raw.is_null() {
                CoTaskMemFree(raw.cast());
            }
            return Err(CoreError::blocked(
                "Cannot resolve the OS user profile directory",
            ));
        }
        let len = (0..32768).position(|i| *raw.add(i) == 0);
        let path =
            len.map(|n| PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(raw, n))));
        CoTaskMemFree(raw.cast());
        path.ok_or_else(|| CoreError::blocked("Invalid OS user profile directory"))
    }
}

#[cfg(windows)]
pub(crate) fn os_home() -> Result<PathBuf, CoreError> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};
    use windows_sys::Win32::Security::TOKEN_QUERY;
    #[link(name = "userenv")]
    unsafe extern "system" {
        fn GetUserProfileDirectoryW(
            token: *mut std::ffi::c_void,
            profile: *mut u16,
            chars: *mut u32,
        ) -> i32;
    }
    let token = ProfileToken::open(TOKEN_QUERY)?;
    let mut chars = 0u32;
    // SAFETY: first call queries the required WCHAR capacity, second call
    // supplies a writable buffer of that exact bounded length.
    unsafe { GetUserProfileDirectoryW(token.0, std::ptr::null_mut(), &mut chars) };
    if !(1..=32768).contains(&chars) {
        return Err(CoreError::blocked(
            "Cannot resolve the OS user profile directory",
        ));
    }
    let mut path = vec![0u16; chars as usize];
    if unsafe { GetUserProfileDirectoryW(token.0, path.as_mut_ptr(), &mut chars) } == 0 {
        return Err(CoreError::blocked(
            "Cannot resolve the OS user profile directory",
        ));
    }
    let end = path
        .iter()
        .position(|character| *character == 0)
        .ok_or_else(|| CoreError::blocked("Invalid OS user profile directory"))?;
    Ok(PathBuf::from(OsString::from_wide(&path[..end])))
}

#[cfg(unix)]
pub(crate) fn os_home() -> Result<PathBuf, CoreError> {
    use std::{
        ffi::{CStr, OsStr},
        os::unix::ffi::OsStrExt,
    };
    let mut buffer = vec![0u8; 64 * 1024];
    unsafe {
        let mut user: libc::passwd = std::mem::zeroed();
        let mut found = std::ptr::null_mut();
        if libc::getpwuid_r(
            libc::geteuid(),
            &mut user,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut found,
        ) != 0
            || found.is_null()
            || user.pw_dir.is_null()
        {
            return Err(CoreError::blocked(
                "Cannot resolve the OS user profile directory",
            ));
        }
        Ok(PathBuf::from(OsStr::from_bytes(
            CStr::from_ptr(user.pw_dir).to_bytes(),
        )))
    }
}
