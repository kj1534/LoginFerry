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

    /// Isolated AGY homes used by `acct run agy` and job bindings.
    pub fn agy_homes_dir(&self) -> PathBuf {
        self.data_dir.join("agy-homes")
    }
}
