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
    identity::{parse_auth, refreshed_at, Identity},
    isolated_env,
    quota::{self, QuotaOptions, FILE_AUTH},
};
use crate::{
    journal::{home_string, Journal},
    paths::Paths,
    process::{self, command_for},
    vault::{
        atomic_write, create_private_dir, decode_json, encode_json, read_bytes,
        reject_reparse_or_symlink, remove_file, resolved_path, resolved_root, within,
        write_headless_config, OperationLock, PlatformCrypto,
    },
    CoreError,
};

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

pub struct Headless {
    root: PathBuf,
    data: PathBuf,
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
        Ok(Self { root, data })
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

    fn require_clear(&self) -> Result<(), CoreError> {
        Journal::new(&self.data, &PlatformCrypto::default()).require_clear()
    }

    fn acquire_slot(
        &self,
        alias: &str,
        create: bool,
    ) -> Result<(PathBuf, OperationLock), CoreError> {
        self.require_clear()?;
        let lock = self.slot_lock(alias)?;
        let home = self.home(alias)?;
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

    pub(crate) fn slot_lock(&self, alias: &str) -> Result<OperationLock, CoreError> {
        validate_alias(alias)?;
        #[cfg(windows)]
        let alias = alias.to_ascii_lowercase();
        OperationLock::at(&self.data.join("headless-locks"), &format!("{alias}.lock"))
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
                let email = parse_auth(&raw).ok().map(|identity| identity.email);
                entries.push(AccountEntry {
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
        let _operation = self.write_lock()?;
        let (home, _slot) = self.acquire_slot(alias, false)?;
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

    pub fn login_headless(
        &self,
        alias: &str,
        binary: Option<&Path>,
    ) -> Result<Identity, CoreError> {
        self.login(alias, binary, false)
    }

    pub(crate) fn login(
        &self,
        alias: &str,
        binary: Option<&Path>,
        json: bool,
    ) -> Result<Identity, CoreError> {
        let binary = quota::resolve_codex(binary)?;
        let (home, _lock) = self.acquire_slot(alias, true)?;
        self.ensure_file_storage(&home)?;
        let mut command = command_for(binary.as_os_str());
        command.arg("login");
        command.args(["-c", FILE_AUTH]);
        isolated_env(&mut command, &home);
        login_command(&mut command, json, &home)?;
        self.save_at(&home).map_err(CoreError::login_save)
    }

    pub fn verify(&self, alias: &str) -> Result<Identity, CoreError> {
        let raw = read_bytes(&self.home(alias)?.join("auth.json"), false)?.expect("required file");
        parse_auth(&raw)
    }

    pub fn save(&self, alias: &str) -> Result<Identity, CoreError> {
        let (home, _lock) = self.acquire_slot(alias, false)?;
        self.save_at(&home)
    }

    /// A restored account receives a fresh file-only profile. No archived
    /// configuration, pending job, default selection or session is executed.
    pub(crate) fn restore_missing(&self, alias: &str, raw: &[u8]) -> Result<(), CoreError> {
        let _lock = self.slot_lock(alias)?;
        let home = self.home(alias)?;
        create_private_dir(&self.root)?;
        let staged = tempfile::Builder::new()
            .prefix(".restore ")
            .tempdir_in(&self.root)?;
        self.ensure_file_storage(staged.path())?;
        atomic_write(&staged.path().join("auth.json"), raw)?;
        self.save_at(staged.path())?;
        if home.try_exists()? {
            return Err(CoreError::blocked(
                "The isolated account directory already exists",
            ));
        }
        fs::rename(staged.path(), &home)?;
        let _ = staged.keep();
        Ok(())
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

    fn save_at(&self, home: &Path) -> Result<Identity, CoreError> {
        let raw = read_bytes(&home.join("auth.json"), false)?.expect("required file");
        let identity = parse_auth(&raw)?;
        let snapshot_path = home.join(".acct-refresh.json");
        let mut snapshots: BTreeMap<String, RefreshSnapshot> = read_bytes(&snapshot_path, true)?
            .map(|raw| decode_json(&raw, "headless refresh history"))
            .transpose()?
            .unwrap_or_default();
        let snapshot = RefreshSnapshot {
            refreshed_at: refreshed_at(&raw),
            digest: format!("{:x}", Sha256::digest(&raw)),
        };
        let owner = identity.owner();
        if snapshots.get(&owner).is_some_and(|old| {
            old.digest != snapshot.digest && snapshot.refreshed_at <= old.refreshed_at
        }) {
            return Err(CoreError::blocked("This headless account already has a newer or incomparable saved credential version"));
        }
        snapshots.insert(owner, snapshot);
        atomic_write(&snapshot_path, &encode_json(&snapshots)?)?;
        Ok(identity)
    }

    pub fn rename(&self, alias: &str, new_alias: &str) -> Result<(), CoreError> {
        let _operation = self.write_lock()?;
        let (old, _slot) = self.acquire_slot(alias, false)?;
        let new = self.home(new_alias)?;
        if old == new {
            return Ok(());
        }
        let _destination = self.slot_lock(new_alias)?;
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
        fs::rename(&old, &new)?;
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
        let (home, _slot) = self.acquire_slot(alias, false)?;
        let auth = home.join("auth.json");
        reject_reparse_or_symlink(&auth)?;
        let has_auth = match fs::metadata(&auth) {
            Ok(meta) if meta.is_file() => true,
            Ok(_) => {
                return Err(CoreError::InvalidConfig(
                    "Headless auth.json must be a regular file".into(),
                ))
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
            remove_file(&auth)?;
        }
        if was_default {
            remove_file(&self.default_path())?;
        }
        Ok(())
    }

    pub fn warmup(&self, aliases: &[String], options: &QuotaOptions) -> WarmupData {
        self.warmup_with(
            aliases,
            |home| {
                let binary = quota::resolve_codex(options.binary.as_deref())?;
                let mut command = command_for(binary.as_os_str());
                command.args([
                    "exec",
                    "-c",
                    FILE_AUTH,
                    "--skip-git-repo-check",
                    "--ephemeral",
                    "-s",
                    "read-only",
                    "Reply OK",
                ]);
                isolated_env(&mut command, home);
                let (success, _) =
                    process::output(&mut command, "Codex warmup", options.timeout_secs)?;
                if success {
                    Ok(())
                } else {
                    Err(CoreError::CommandFailed("Codex warmup failed".into()))
                }
            },
            |alias, home| quota::query(alias, AccountScope::Headless, home, options),
        )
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
                    self.ensure_file_storage(&home)?;
                    let warmup_error = runner(&home).err();
                    let quota = query(alias, &home);
                    Ok::<_, CoreError>((quota, warmup_error))
                };
                match work() {
                    Ok((entry, warmup_error)) => WarmupResult {
                        alias: alias.clone(),
                        windows: entry.windows,
                        error: warmup_error.map(|error| error.error_info()).or(entry.error),
                    },
                    Err(error) => WarmupResult {
                        alias: alias.clone(),
                        windows: Default::default(),
                        error: Some(error.error_info()),
                    },
                }
            }),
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
            let (_home, _lock) = self.prepare_run(target, &mut command)?;
            let status = command.status()?;
            return Ok(RunResult {
                exit_code: exit_code(status),
                binding_error: None,
                token_persistence_error: None,
            });
        }
        self.run_with_output(target, &mut command, io::stdout(), io::stderr())
    }

    fn prepare_run(
        &self,
        target: RunTarget<'_>,
        command: &mut Command,
    ) -> Result<(PathBuf, OperationLock), CoreError> {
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
        if matches!(target, RunTarget::Alias("default"))
            && read_bytes(&home.join("auth.json"), true)?.is_none()
        {
            return Err(CoreError::blocked(
                "The default headless account needs to sign in",
            ));
        }
        if binding.is_some_and(|binding| binding.home_dir != home_string(&home)) {
            return Err(CoreError::blocked(
                "Job binding does not match the account's isolated home",
            ));
        }
        self.ensure_file_storage(&home)?;
        isolated_env(command, &home);
        command.stdin(Stdio::inherit());
        Ok((home, lock))
    }

    pub(crate) fn run_with_output(
        &self,
        target: RunTarget<'_>,
        command: &mut Command,
        stdout: impl Write,
        stderr: impl Write + Send,
    ) -> Result<RunResult, CoreError> {
        let (home, _lock) = self.prepare_run(target, command)?;
        let (code, ids) = run_captured(command, stdout, stderr)?;
        let alias = home
            .file_name()
            .and_then(|name| name.to_str())
            .expect("validated alias");
        Ok(RunResult {
            exit_code: code,
            binding_error: bind_job_entries(
                &self.data,
                AccountProvider::Codex,
                alias,
                &home,
                None,
                ids,
            )
            .err(),
            token_persistence_error: None,
        })
    }
}

pub(crate) fn run_captured(
    command: &mut Command,
    mut stdout: impl Write,
    mut stderr: impl Write + Send,
) -> Result<(i32, BTreeSet<String>), CoreError> {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut out = child.stdout.take().expect("piped stdout");
    let mut err = child.stderr.take().expect("piped stderr");
    let mut out_capture = Capture::default();
    let mut err_capture = Capture::default();
    let streams = thread::scope(|scope| {
        // `cospan` announces started jobs on stderr, so both streams are inspected.
        let err_capture = &mut err_capture;
        let errors = scope.spawn(move || tee(&mut err, &mut stderr, |data| err_capture.feed(data)));
        let output = tee(&mut out, &mut stdout, |data| out_capture.feed(data));
        output.and(errors.join().expect("stderr worker"))
    });
    let status = child.wait();
    streams?;
    let status = status?;
    out_capture.finish();
    err_capture.finish();
    let mut ids = out_capture.ids;
    ids.extend(err_capture.ids);
    Ok((exit_code(status), ids))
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
    if ids.is_empty() {
        return Ok(());
    }
    let _lock = lock_jobs(data)?;
    let mut jobs = load_jobs(data)?;
    let created_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
    let home_dir = home_string(home);
    let (sub, credential_id) = identity.map_or((None, None), |(sub, id)| (sub, Some(id)));
    for id in ids {
        if let Some(existing) = jobs.get_mut(&id) {
            let matching_slot = match provider {
                AccountProvider::Codex => same_alias(&existing.alias, alias),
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

pub(crate) fn login_command(
    command: &mut Command,
    json: bool,
    home: &Path,
) -> Result<(), CoreError> {
    let path = home.join("auth.json");
    let before = read_bytes(&path, true)?;
    login_command_for(command, json, "Codex login")?;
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
pub(crate) fn login_command_for(
    command: &mut Command,
    json: bool,
    label: &str,
) -> Result<(), CoreError> {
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
        .map_err(|error| CoreError::CommandFailed(format!("{label} could not start. {error}")))?;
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
        AccountProvider::Codex => Some(format!(
            "acct run codex --for-job {id} -- cospan continue --id {id} --wait --prompt \"Continue\""
        )),
        // An AGY job can only be reopened by its conversation ID (`agy --conversation`,
        // surfaced by `acct status`); `acct run agy --for-job <id> -- agy` would just
        // start a blank session, so no resume command is offered.
        AccountProvider::Agy => None,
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
        (AccountProvider::Codex, Some(alias)) => {
            Some(format!("acct run codex {alias} -- cospan restart {id}"))
        }
        (AccountProvider::Agy, Some(alias)) => Some(format!("acct run agy {alias} -- agy")),
        (AccountProvider::Codex | AccountProvider::Agy, None) => None,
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
    build_wakeup_plan_with_job_agy(
        vec![binding],
        &codex,
        &agy,
        &job_agy,
        binding_verifier(paths, offline),
    )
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
        quota::query(alias, AccountScope::Headless, home, &options)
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
    move |binding: &JobBinding| {
        binding.provider != AccountProvider::Agy
            || resolved.as_ref().is_some_and(|(vault, root)| {
                crate::agy::slots::resolve_for_job_binding(vault, binding, &configured_root, root)
                    .is_ok()
            })
    }
}

/// Query the bound Codex slot first and only pay for other slots when it cannot run.
fn codex_slots_for_job(
    paths: &Paths,
    binding: &JobBinding,
    offline: bool,
    timeout_secs: u64,
) -> Result<Vec<CodexQuotaEntry>, CoreError> {
    if binding.home_dir.is_empty() {
        return Ok(Vec::new());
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
        Some((alias, home)) => quota::query(alias, AccountScope::Headless, home, &options),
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
        quota::query(alias, AccountScope::Headless, home, &options)
    }));
    Ok(entries)
}

/// Placeholder quota entry for a binding whose isolated home no longer exists.
fn unbound_codex_entry(binding: &JobBinding) -> CodexQuotaEntry {
    CodexQuotaEntry {
        alias: binding.alias.clone(),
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
    let alternative = best_alternative(binding, accounts);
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
        resume_command: resume_command(binding).unwrap_or_default(),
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
