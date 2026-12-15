use std::{
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use acct_protocol::{
    AccountEntry, AccountProvider, AccountScope, AccountsListData, RecoverData, ServiceAction,
    ServiceData, ServiceHealth, SessionSummary, SwitchData, SwitchScope,
};
use serde::Serialize;
use serde_json::json;

use super::{
    headless::{self, login_command, Headless},
    identity::{parse_auth, Identity},
    isolated_env,
    platform::{
        codex_processes, codex_version, require_codex_closed, start_codex_desktop,
        stop_codex_processes,
    },
    quota::resolve_codex,
    state_db::{DesktopState, StateBackend},
    workspace::{self, config_version},
};
use crate::{
    journal::{home_string, pending_files, Journal, Record, TargetFiles, Targets, COMMIT},
    paths::Paths,
    process::command_for,
    vault::{
        read_bytes, resolved_root, within, AccountRecord, OperationLock, PlatformCrypto, Vault,
        VaultCrypto, VaultStore,
    },
    CoreError,
};

pub struct Inspection {
    pub accounts: AccountsListData,
    pub current: Option<Identity>,
    pub sources: Vec<(String, usize, usize)>,
    pub shared: (usize, usize),
    pub pending: bool,
    pub state_backend: StateBackend,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceOwnerCandidate {
    pub owner: String,
    pub alias: Option<String>,
    pub email: Option<String>,
    pub local_projects: usize,
    pub remote_projects: usize,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SwitchOptions<'a> {
    pub dry_run: bool,
    pub source_owner: Option<&'a str>,
    pub state_backend: Option<StateBackend>,
}

pub struct SwitchResult {
    pub data: SwitchData,
    pub source_owner: String,
    pub shared: (usize, usize),
}

pub struct Service {
    pub home: PathBuf,
    pub data: PathBuf,
    pub state: DesktopState,
    crypto: Arc<dyn VaultCrypto>,
    guard: Box<dyn Fn() -> Result<(), CoreError> + Send + Sync>,
}

impl Service {
    pub fn new(home: &Path, data: &Path) -> Result<Self, CoreError> {
        Self::with_native_backend(home, data, StateBackend::Sqlite)
    }

    fn with_native_backend(
        home: &Path,
        data: &Path,
        backend: StateBackend,
    ) -> Result<Self, CoreError> {
        Self::with_options(
            home,
            data,
            backend,
            Arc::new(PlatformCrypto::default()),
            // The switch guard also blocks on desktop processes that cannot be safely stopped.
            require_codex_closed,
        )
    }

    pub fn with_options(
        home: &Path,
        data: &Path,
        kind: StateBackend,
        crypto: Arc<dyn VaultCrypto>,
        guard: impl Fn() -> Result<(), CoreError> + Send + Sync + 'static,
    ) -> Result<Self, CoreError> {
        let home = resolved_root(home)?;
        let data = resolved_root(data)?;
        if home.to_str().is_none() {
            return Err(CoreError::InvalidConfig(
                "The desktop home must have a UTF-8 path for recovery".into(),
            ));
        }
        if within(&data, &home) {
            return Err(CoreError::InvalidConfig(
                "The account vault must be outside the Codex desktop home".into(),
            ));
        }
        let state = DesktopState::new(&home, kind);
        Ok(Self {
            home,
            data,
            state,
            crypto,
            guard: Box::new(guard),
        })
    }

    pub fn store(&self) -> VaultStore<'_> {
        VaultStore::new(&self.data, self.crypto.as_ref())
    }

    pub fn journal(&self) -> Journal<'_> {
        Journal::new(&self.data, self.crypto.as_ref())
    }

    fn desktop_entries(
        vault: &Vault,
        current: Option<&Identity>,
        home: &Path,
    ) -> Vec<AccountEntry> {
        let current_owner = current.map(Identity::owner);
        let mut entries: Vec<_> = vault
            .accounts
            .iter()
            .map(|(owner, entry)| AccountEntry {
                provider: AccountProvider::Codex,
                alias: entry.alias.clone(),
                scope: Some(AccountScope::Desktop),
                codex_home: Some(home_string(home)),
                email: Some(entry.email.clone()),
                active: current_owner.as_ref() == Some(owner),
                auth_method: None,
                project_id: None,
                location: None,
                user_tier: None,
            })
            .collect();
        if let Some(current) = current.filter(|_| !entries.iter().any(|entry| entry.active)) {
            entries.push(AccountEntry {
                provider: AccountProvider::Codex,
                alias: current.email.clone(),
                scope: Some(AccountScope::Desktop),
                codex_home: Some(home_string(home)),
                email: Some(current.email.clone()),
                active: true,
                auth_method: None,
                project_id: None,
                location: None,
                user_tier: None,
            });
        }
        entries.sort_by(|a, b| a.alias.cmp(&b.alias));
        entries
    }

    pub(super) fn require_closed(&self) -> Result<(), CoreError> {
        (self.guard)()
    }

    pub(crate) fn current(&self) -> Result<Option<Identity>, CoreError> {
        read_bytes(&self.home.join("auth.json"), true)?
            .as_deref()
            .map(parse_auth)
            .transpose()
    }

    pub(crate) fn active_account(&self) -> Result<Option<AccountEntry>, CoreError> {
        let Some(current) = self.current()? else {
            return Ok(None);
        };
        Ok(
            Self::desktop_entries(&self.store().load()?, Some(&current), &self.home)
                .into_iter()
                .find(|entry| entry.active),
        )
    }

    pub fn inspect(&self) -> Result<Inspection, CoreError> {
        self.inspect_with_vault().map(|(inspection, _)| inspection)
    }

    fn inspect_with_vault(&self) -> Result<(Inspection, Vault), CoreError> {
        let current = self.current()?;
        let vault = self.store().load()?;
        let accounts = AccountsListData {
            accounts: Self::desktop_entries(&vault, current.as_ref(), &self.home),
        };
        let sources = match self.state.read()? {
            Some(raw) => workspace::candidates(&self.state.decode(&raw)?)?,
            None => Vec::new(),
        };
        let shared = sources
            .first()
            .map_or((0, 0), |(_, local, remote)| (*local, *remote));
        Ok((
            Inspection {
                accounts,
                current,
                sources,
                shared,
                pending: self.journal().pending()?,
                state_backend: self.state.kind,
            },
            vault,
        ))
    }

    pub fn source_candidates(&self) -> Result<Vec<SourceOwnerCandidate>, CoreError> {
        let (inspection, vault) = self.inspect_with_vault()?;
        Ok(inspection
            .sources
            .into_iter()
            .map(|(owner, local_projects, remote_projects)| {
                let account = vault.accounts.get(&owner);
                SourceOwnerCandidate {
                    owner,
                    alias: account.map(|entry| entry.alias.clone()),
                    email: account.map(|entry| entry.email.clone()),
                    local_projects,
                    remote_projects,
                }
            })
            .collect())
    }

    pub fn list_accounts(
        &self,
        headless: Option<&Headless>,
    ) -> Result<AccountsListData, CoreError> {
        let current = self.current()?;
        let mut accounts =
            Self::desktop_entries(&self.store().load()?, current.as_ref(), &self.home);
        if let Some(headless) = headless {
            accounts.extend(headless.list_accounts()?.accounts);
        }
        Ok(AccountsListData { accounts })
    }

    pub fn from_paths(paths: &Paths) -> Result<Self, CoreError> {
        Self::new(&paths.codex_desktop_home, &paths.data_dir)
    }

    /// Bound Codex jobs live in their own headless homes, so a desktop switch never
    /// rewrites them; surface them as sessions instead.
    fn bound_sessions(&self) -> Vec<SessionSummary> {
        let Ok(jobs) = headless::load_jobs(&self.data) else {
            return Vec::new();
        };
        headless::sorted_bindings(jobs)
            .into_iter()
            .filter(|binding| binding.provider == AccountProvider::Codex)
            .map(|binding| SessionSummary {
                provider: AccountProvider::Codex,
                pid: None,
                cwd: (!binding.home_dir.is_empty()).then(|| binding.home_dir.clone()),
                conversation_id: None,
                title: None,
                job_id: Some(binding.job_id.clone()),
                alias: Some(binding.alias.clone()),
                resume_command: headless::resume_command(&binding),
                restart_hint: headless::restart_hint(&binding, None),
                interrupted: false,
            })
            .collect()
    }

    fn write_lock(&self) -> Result<OperationLock, CoreError> {
        let lock = OperationLock::acquire(&self.data)?;
        self.journal().require_clear()?;
        Ok(lock)
    }

    pub fn import_account(&self, path: &Path, alias: Option<&str>) -> Result<String, CoreError> {
        self.import_account_with_alias(path, alias)
            .map(|(owner, _)| owner)
    }

    pub(crate) fn import_account_with_alias(
        &self,
        path: &Path,
        alias: Option<&str>,
    ) -> Result<(String, String), CoreError> {
        let _lock = self.write_lock()?;
        self.store_account(path, alias)
    }

    fn store_account(
        &self,
        path: &Path,
        alias: Option<&str>,
    ) -> Result<(String, String), CoreError> {
        let raw = read_bytes(path, false)?.expect("required file");
        if raw.len() > 2 * 1024 * 1024 {
            return Err(CoreError::InvalidConfig(
                "Authentication file exceeds 2 MiB".into(),
            ));
        }
        let store = self.store();
        let mut vault = store.load()?;
        let owner = vault.put_account(&raw, alias.unwrap_or_default(), false)?;
        let alias = vault.accounts[&owner].alias.clone();
        check_alias(&vault, &owner, &alias)?;
        store.save(&vault)?;
        Ok((owner, alias))
    }

    pub(crate) fn login_desktop(&self, alias: &str, json: bool) -> Result<(), CoreError> {
        let _lock = self.write_lock()?;
        (self.guard)()?;
        let binary = resolve_codex(None)?;
        let mut command = command_for(binary.as_os_str());
        command.arg("login");
        isolated_env(&mut command, &self.home);
        login_command(&mut command, json, &self.home)?;
        self.store_account(&self.home.join("auth.json"), Some(alias))
            .map_err(CoreError::login_save)?;
        Ok(())
    }

    pub(crate) fn save_if_new(&self) -> Result<Option<String>, CoreError> {
        let _lock = self.write_lock()?;
        let path = self.home.join("auth.json");
        let Some(raw) = read_bytes(&path, true)? else {
            return Ok(None);
        };
        let identity = parse_auth(&raw)?;
        let owner = identity.owner();
        let store = self.store();
        let mut vault = store.load()?;
        if vault.accounts.contains_key(&owner) {
            return Ok(None);
        }
        let base = identity.email.as_str();
        let base =
            if base.starts_with('-') || base.trim() != base || base.chars().any(char::is_control) {
                "codex"
            } else {
                base
            };
        let mut alias = base.to_owned();
        for suffix in 2.. {
            if check_alias(&vault, &owner, &alias).is_ok() {
                break;
            }
            alias = format!("{base} ({suffix})");
        }
        vault.put_account(&raw, &alias, false)?;
        if read_bytes(&path, true)?.as_ref() != Some(&raw) {
            return Err(CoreError::blocked(
                "The desktop login changed during automatic save",
            ));
        }
        store.save(&vault)?;
        Ok(Some(alias))
    }

    pub fn save_current_desktop(&self, alias: Option<&str>) -> Result<String, CoreError> {
        self.import_account(&self.home.join("auth.json"), alias)
    }

    pub fn verify(&self, target: &str) -> Result<Identity, CoreError> {
        let vault = self.store().load()?;
        let (owner, account) = find_account(&vault, target)?;
        verified(owner, account)
    }

    pub fn rename_account(&self, target: &str, new_alias: &str) -> Result<(), CoreError> {
        let new_alias = new_alias.trim();
        if new_alias.is_empty() {
            return Err(CoreError::InvalidArgs("Account alias is empty".into()));
        }
        let _lock = self.write_lock()?;
        let store = self.store();
        let mut vault = store.load()?;
        let (owner, _) = find_account(&vault, target)?;
        check_alias(&vault, owner, new_alias)?;
        let owner = owner.to_owned();
        vault
            .accounts
            .get_mut(&owner)
            .expect("resolved owner")
            .alias = new_alias.into();
        store.save(&vault)
    }

    pub fn remove_account(&self, target: &str) -> Result<(), CoreError> {
        let _lock = self.write_lock()?;
        let store = self.store();
        let mut vault = store.load()?;
        let (owner, _) = find_account(&vault, target)?;
        let owner = owner.to_owned();
        vault.accounts.remove(&owner);
        vault.workspace_owners.retain(|value| value != &owner);
        store.save(&vault)
    }

    pub fn switch(
        &self,
        target: &str,
        options: SwitchOptions<'_>,
    ) -> Result<SwitchResult, CoreError> {
        self.switch_checked(target, options, None)
    }

    pub(crate) fn switch_checked(
        &self,
        target: &str,
        options: SwitchOptions<'_>,
        expected: Option<(&str, &str)>,
    ) -> Result<SwitchResult, CoreError> {
        let _lock = self.write_lock()?;
        (self.guard)()?;
        let store = self.store();
        let state = DesktopState::new(&self.home, options.state_backend.unwrap_or(self.state.kind));
        let paths = TargetFiles {
            auth: &self.home.join("auth.json"),
            state: &state,
            vault: &store.path,
        };
        let before = paths.read()?;
        let config = config_version(&self.home)?;
        let (Some(current_raw), Some(state_raw)) = (&before.auth, &before.state) else {
            return Err(CoreError::blocked(
                "Sign in to Codex desktop before switching accounts",
            ));
        };
        let current = parse_auth(current_raw)?;
        let mut vault = store.decode(before.vault.as_deref())?;
        let (owner, account) = find_account(&vault, target)?;
        let account_identity = verified(owner, account)?;
        if expected.is_some_and(|(from, to)| current.owner() != from || owner != to) {
            return Err(CoreError::blocked("The desktop account selection changed"));
        }
        let alias = account.alias.clone();
        let auth = if current.owner() == owner {
            current_raw.clone()
        } else {
            account.raw()?
        };
        // Codex may have refreshed the active file since the last import.
        vault.put_account(current_raw, "", true)?;
        let prepared = workspace::prepare(
            &state.decode(state_raw)?,
            &current,
            &account_identity,
            options.source_owner,
        )?;
        let shared = workspace::counts(&prepared.workspace);
        vault.workspace = Some(json!(prepared.workspace));
        vault.workspace_owners.push(account_identity.owner());
        vault.workspace_owners.sort_unstable();
        vault.workspace_owners.dedup();
        let after = Targets {
            auth: Some(auth),
            state: Some(state.encode(&prepared.state, state_raw)?),
            vault: Some(store.encode(&vault)?),
        };
        (self.guard)()?;
        if paths.read()? != before || config_version(&self.home)? != config {
            return Err(CoreError::blocked(
                "Codex files changed during switch preparation",
            ));
        }
        let result = SwitchResult {
            data: SwitchData {
                dry_run: options.dry_run,
                provider: AccountProvider::Codex,
                target_alias: alias,
                scope: Some(SwitchScope::Desktop),
                state_backend: Some(state.kind),
                actions: vec![
                    "Update desktop workspace state".into(),
                    "Replace desktop authentication".into(),
                    "Save account vault".into(),
                ],
                rollback_available: !options.dry_run,
                // Switching the desktop account leaves bound `cospan` jobs on their own
                // isolated homes; report them so callers can resume or restart them.
                sessions: self.bound_sessions(),
            },
            shared,
            source_owner: prepared.source_owner,
        };
        if options.dry_run {
            return Ok(result);
        }

        let journal = self.journal();
        let record = Record {
            version: 2,
            home: home_string(&self.home),
            state_backend: Some(state.kind),
            old: before,
            new: after,
        };
        let encrypted = journal.begin(&record)?;
        let commit = || {
            journal.backup(&encrypted)?;
            for target in COMMIT {
                (self.guard)()?;
                if config_version(&self.home)? != config {
                    return Err(CoreError::blocked(
                        "Codex config.toml changed during the switch",
                    ));
                }
                paths.write(target, record.new.get(target), record.old.get(target))?;
            }
            (self.guard)()?;
            if paths.read()? != record.new || config_version(&self.home)? != config {
                return Err(CoreError::blocked(
                    "Verification found changes during the switch",
                ));
            }
            Ok(())
        };
        if let Err(error) = commit() {
            journal.recover(&self.home, &store.path, true)?;
            return Err(error);
        }
        journal.finish()?;
        Ok(result)
    }

    pub fn recover(&self) -> Result<RecoverData, CoreError> {
        let _lock = OperationLock::acquire(&self.data)?;
        let journal = self.journal();
        let pending = pending_files(&self.data)?;
        if pending.iter().any(|name| !journal.path.ends_with(name)) {
            return Err(CoreError::RecoveryRequired(
                "A pending switch uses a different platform's journal format".into(),
            ));
        }
        let recovered = if pending.is_empty() {
            false
        } else {
            (self.guard)()?;
            journal.recover(&self.home, &self.store().path, false)?
        };
        Ok(RecoverData {
            provider: AccountProvider::Codex,
            recovered,
            status: if recovered { "recovered" } else { "clear" }.into(),
            message: if recovered {
                "Pending switch resolved"
            } else {
                "No pending switch"
            }
            .into(),
            details: None,
        })
    }
}

pub fn service_codex(paths: &Paths, action: ServiceAction) -> Result<ServiceData, CoreError> {
    let (pids, version, details) = match action {
        ServiceAction::Status => {
            let pids = codex_processes()?;
            let sources = |backend| match Service::with_native_backend(
                &paths.codex_desktop_home,
                &paths.data_dir,
                backend,
            )
            .and_then(|service| service.source_candidates())
            {
                Ok(sources) => json!({ "sources": sources }),
                Err(error) => json!({ "sources": [], "warnings": [error.to_string()] }),
            };
            // Keep the default status fields available to existing CLI consumers.
            let mut details = sources(StateBackend::Sqlite);
            details["pids"] = json!(pids);
            details["json_state"] = sources(StateBackend::Json);
            let version = resolve_codex(None)
                .and_then(|binary| codex_version(&binary))
                .ok();
            (pids, version, details)
        }
        ServiceAction::Stop => {
            let stopped_pids = stop_codex_processes(8)?;
            let pids = codex_processes()?;
            if !pids.is_empty() {
                return Err(CoreError::PreflightBlocked {
                    message: "Codex processes appeared again after stopping".into(),
                    details: Some(json!({ "pids": pids })),
                });
            }
            let details = json!({ "pids": pids, "stopped_pids": stopped_pids });
            (pids, None, details)
        }
        ServiceAction::Start => {
            let service = Service::from_paths(paths)?;
            let _lock = service.write_lock()?;
            let mut pids = codex_processes()?;
            if pids.is_empty() {
                start_codex_desktop()?;
                let deadline = Instant::now() + Duration::from_secs(8);
                while pids.is_empty() {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(CoreError::CommandFailed(
                            "Codex desktop did not start before the readiness check timed out"
                                .into(),
                        ));
                    }
                    thread::sleep(remaining.min(Duration::from_millis(100)));
                    pids = codex_processes()?;
                }
            }
            let details = json!({ "pids": pids });
            (pids, None, details)
        }
        _ => {
            return Err(CoreError::InvalidArgs(
                "Codex service supports status, start, and stop".into(),
            ))
        }
    };
    Ok(ServiceData {
        action,
        service: ServiceHealth {
            name: "codex".into(),
            running: !pids.is_empty(),
        },
        version,
        logs: Vec::new(),
        details: Some(details),
    })
}

fn find_account<'a>(
    vault: &'a Vault,
    target: &str,
) -> Result<(&'a str, &'a AccountRecord), CoreError> {
    if let Some((owner, record)) = vault.accounts.get_key_value(target) {
        return Ok((owner, record));
    }
    let mut aliases = vault
        .accounts
        .iter()
        .filter(|(_, entry)| entry.alias == target);
    let (owner, record) = aliases
        .next()
        .ok_or_else(|| CoreError::InvalidArgs("Codex account was not found".into()))?;
    if aliases.next().is_some() {
        return Err(CoreError::InvalidArgs(
            "Account alias is ambiguous; use the owner ID".into(),
        ));
    }
    Ok((owner, record))
}

fn check_alias(vault: &Vault, owner: &str, alias: &str) -> Result<(), CoreError> {
    if vault
        .accounts
        .iter()
        .any(|(other, entry)| other != owner && (entry.alias == alias || other == alias))
    {
        return Err(CoreError::InvalidArgs(
            "Account alias is already in use".into(),
        ));
    }
    Ok(())
}

fn verified(owner: &str, account: &AccountRecord) -> Result<Identity, CoreError> {
    let identity = parse_auth(&account.raw()?)?;
    if identity.owner() != owner {
        return Err(CoreError::CredentialInvalid(
            "Vault entry does not match its authentication identity".into(),
        ));
    }
    Ok(identity)
}
