use std::{
    fs,
    path::{Path, PathBuf},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::Utc;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{
    codex::state_db::{DesktopState, StateBackend},
    vault::{
        atomic_write, decode_json, encode_json, read_bytes, reject_reparse_or_symlink, remove_file,
        VaultCrypto,
    },
    CoreError,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    Auth,
    State,
    Vault,
}

pub(crate) const COMMIT: [Target; 3] = [Target::State, Target::Auth, Target::Vault];
const ROLLBACK: [Target; 3] = [Target::Vault, Target::Auth, Target::State];

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Targets {
    #[serde(with = "packed_bytes")]
    pub auth: Option<Vec<u8>>,
    #[serde(with = "packed_bytes")]
    pub state: Option<Vec<u8>>,
    #[serde(with = "packed_bytes")]
    pub vault: Option<Vec<u8>>,
}

impl Targets {
    pub fn get(&self, target: Target) -> Option<&[u8]> {
        match target {
            Target::Auth => &self.auth,
            Target::State => &self.state,
            Target::Vault => &self.vault,
        }
        .as_deref()
    }
}

mod packed_bytes {
    use super::*;

    pub fn serialize<S: Serializer>(
        value: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value
            .as_ref()
            .map(|bytes| STANDARD.encode(bytes))
            .serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|encoded| STANDARD.decode(encoded).map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Record {
    pub version: u32,
    pub home: String,
    pub state_backend: Option<StateBackend>,
    pub old: Targets,
    pub new: Targets,
}

pub struct Journal<'a> {
    pub path: PathBuf,
    crypto: &'a dyn VaultCrypto,
}

impl<'a> Journal<'a> {
    pub fn new(data_dir: &Path, crypto: &'a dyn VaultCrypto) -> Self {
        #[cfg(windows)]
        let data_dir = crate::vault::mounted_root(data_dir);
        let file = if cfg!(windows) {
            "pending.dpapi"
        } else {
            "pending.json"
        };
        Self {
            path: data_dir.join(file),
            crypto,
        }
    }

    pub fn pending(&self) -> Result<bool, CoreError> {
        reject_reparse_or_symlink(&self.path)?;
        Ok(self.path.try_exists()?)
    }

    pub fn require_clear(&self) -> Result<(), CoreError> {
        if !pending_files(self.path.parent().expect("journal data directory"))?.is_empty() {
            return Err(CoreError::RecoveryRequired(
                "A pending switch must be recovered before another write".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn begin(&self, record: &Record) -> Result<Vec<u8>, CoreError> {
        self.require_clear()?;
        let encrypted = self.crypto.encrypt(&encode_json(record)?)?;
        atomic_write(&self.path, &encrypted)?;
        Ok(encrypted)
    }

    pub(crate) fn backup(&self, encrypted: &[u8]) -> Result<(), CoreError> {
        let dir = self.path.with_file_name("backups");
        let name = Utc::now().format("%Y%m%dT%H%M%S%9fZ.dpapi").to_string();
        atomic_write(&dir.join(name), encrypted)?;
        let mut backups = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if entry.path().extension().is_some_and(|ext| ext == "dpapi") {
                reject_reparse_or_symlink(&entry.path())?;
                if entry.file_type()?.is_file() {
                    backups.push(entry.path());
                }
            }
        }
        backups.sort_unstable();
        for old in backups.iter().take(backups.len().saturating_sub(10)) {
            remove_file(old)?;
        }
        Ok(())
    }

    /// The most recent switch on this device only, never a user-chosen backup.
    fn latest_switch_path(&self) -> Result<PathBuf, CoreError> {
        let dir = self.path.with_file_name("backups");
        reject_reparse_or_symlink(&dir)?;
        let missing =
            || CoreError::blocked("Switch the desktop account immediately before resuming");
        if !dir.try_exists()? {
            return Err(missing());
        }
        let mut latest = None;
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().is_some_and(|ext| ext == "dpapi")
                && latest.as_ref().is_none_or(|prev| &path > prev)
            {
                latest = Some(path);
            }
        }
        let path = latest.ok_or_else(missing)?;
        reject_reparse_or_symlink(&path)?;
        Ok(path)
    }
    /// Long-lived resumes bind the original journal object, not a wall-clock
    /// freshness deadline, when observing the settled native result.
    pub(crate) fn switch_generation(&self) -> Result<[u8; 32], CoreError> {
        crate::native_lock::marker_version(&self.latest_switch_path()?)?
            .ok_or_else(|| CoreError::blocked("The original switch record is unavailable"))
    }
    pub(crate) fn recent_switch(&self) -> Result<Record, CoreError> {
        let missing =
            || CoreError::blocked("Switch the desktop account immediately before resuming");
        let path = self.latest_switch_path()?;
        if fs::metadata(&path)?
            .modified()?
            .elapsed()
            .map_or(true, |age| age.as_secs() > 600)
        {
            return Err(missing());
        }
        let bytes = read_bytes(&path, false)?.expect("required file");
        decode_json(&self.crypto.decrypt(&bytes)?, "desktop switch")
    }

    pub(crate) fn finish(&self) -> Result<(), CoreError> {
        remove_file(&self.path)
    }

    pub(crate) fn recover(
        &self,
        home: &Path,
        vault_path: &Path,
        rollback: bool,
        before_write: impl FnOnce() -> Result<(), CoreError>,
    ) -> Result<bool, CoreError> {
        let recover = || {
            let Some(raw) = read_bytes(&self.path, true)? else {
                return Ok(false);
            };
            let record: Record = decode_json(&self.crypto.decrypt(&raw)?, "recovery journal")?;
            let kind = match record.version {
                1 => StateBackend::Json,
                2 => record
                    .state_backend
                    .ok_or_else(|| recovery_error("Recovery journal has no state backend"))?,
                _ => return Err(recovery_error("Unsupported recovery journal version")),
            };
            if record.home != home_string(home) {
                return Err(recovery_error(
                    "Recovery journal belongs to a different Codex home",
                ));
            }
            if record.old.state.is_none() || record.new.state.is_none() {
                return Err(recovery_error(
                    "Recovery journal has no desktop state snapshot",
                ));
            }
            let state = DesktopState::new(home, kind);
            let files = TargetFiles {
                auth: &home.join("auth.json"),
                state: &state,
                vault: vault_path,
            };
            let now = files.read()?;
            if COMMIT.into_iter().any(|target| {
                now.get(target) != record.old.get(target)
                    && now.get(target) != record.new.get(target)
            }) {
                return Err(recovery_error(
                    "Files changed since the last switch. The recovery journal has been preserved",
                ));
            }
            if rollback || now != record.new {
                // Historical journals may predate native-resource ownership.
                // Establish it only after verifying the record's home, backend,
                // and every live target, and before the first rollback write.
                if ROLLBACK
                    .into_iter()
                    .any(|target| now.get(target) != record.old.get(target))
                {
                    before_write()?;
                }
                for target in ROLLBACK {
                    if now.get(target) != record.old.get(target) {
                        files.write(target, record.old.get(target), now.get(target))?;
                    }
                }
                if files.read()? != record.old {
                    return Err(recovery_error(
                        "Files changed during rollback. The recovery journal has been preserved",
                    ));
                }
            }
            self.finish()?;
            Ok(true)
        };
        recover().map_err(|error| match error {
            CoreError::RecoveryRequired(_) => error,
            other => recovery_error(format!("Recovery could not finish. {other}")),
        })
    }
}

pub(crate) fn pending_files(data: &Path) -> Result<Vec<&'static str>, CoreError> {
    let mut pending = Vec::new();
    for name in ["pending.dpapi", "pending.json"] {
        let path = data.join(name);
        reject_reparse_or_symlink(&path)?;
        if path.try_exists()? {
            pending.push(name);
        }
    }
    Ok(pending)
}

fn recovery_error(message: impl Into<String>) -> CoreError {
    CoreError::RecoveryRequired(message.into())
}

pub(crate) fn home_string(home: &Path) -> String {
    let path = home.to_string_lossy();
    #[cfg(windows)]
    {
        // Python journals use the ordinary drive or UNC spelling.
        if let Some(unc) = path.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{unc}");
        }
        if let Some(local) = path.strip_prefix(r"\\?\") {
            if local.as_bytes().get(1) == Some(&b':') {
                return local.into();
            }
        }
    }
    path.into_owned()
}

pub(crate) struct TargetFiles<'a> {
    pub auth: &'a Path,
    pub state: &'a DesktopState,
    pub vault: &'a Path,
}

impl TargetFiles<'_> {
    pub fn read(&self) -> Result<Targets, CoreError> {
        Ok(Targets {
            auth: self.read_one(Target::Auth)?,
            state: self.read_one(Target::State)?,
            vault: self.read_one(Target::Vault)?,
        })
    }

    pub fn read_one(&self, target: Target) -> Result<Option<Vec<u8>>, CoreError> {
        match target {
            Target::State => self.state.read(),
            Target::Auth => read_bytes(self.auth, true),
            Target::Vault => read_bytes(self.vault, true),
        }
    }

    pub fn write(
        &self,
        target: Target,
        raw: Option<&[u8]>,
        expected: Option<&[u8]>,
    ) -> Result<(), CoreError> {
        let path = match target {
            Target::State => {
                let (Some(raw), Some(expected)) = (raw, expected) else {
                    return Err(recovery_error("Missing desktop state in transaction"));
                };
                return self.state.write(raw, expected);
            }
            Target::Auth => self.auth,
            Target::Vault => self.vault,
        };
        if read_bytes(path, true)?.as_deref() != expected {
            return Err(CoreError::blocked(
                "A switch target changed before the write",
            ));
        }
        match raw {
            Some(raw) => atomic_write(path, raw),
            None if expected.is_some() => remove_file(path),
            None => Ok(()),
        }
    }
}
