use std::{
    cmp::Ordering,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use acct_protocol::{
    AccountEntry, AccountProvider, AccountScope, AccountsListData, RecoverData, ServiceAction,
    ServiceData, ServiceHealth, SessionSummary, SwitchData, SwitchIntentAccount, SwitchScope,
};
use serde::Serialize;
use serde_json::json;

use super::{
    headless::{self, native_login, Headless},
    identity::{known_refreshed_at, parse_auth, Identity},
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
    native_lock::{NativeLockSet, NativeResource},
    paths::Paths,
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
    accounts_root: Option<PathBuf>,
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
            accounts_root: None,
            guard: Box::new(guard),
        })
    }

    pub fn store(&self) -> VaultStore<'_> {
        VaultStore::new(&self.data, self.crypto.as_ref())
    }

    pub fn journal(&self) -> Journal<'_> {
        Journal::new(&self.data, self.crypto.as_ref())
    }

    fn capture_state(
        vault: &Vault,
        owner: &str,
        raw: &[u8],
    ) -> Option<acct_protocol::LoginSaveState> {
        use acct_protocol::LoginSaveState::*;
        let Some(entry) = vault.accounts.get(owner) else {
            return Some(Unsaved);
        };
        verified(owner, entry).ok()?;
        let saved = entry.raw().ok()?;
        if entry.reauth_pending {
            Some(PendingReauth)
        } else if saved == raw {
            Some(Saved)
        } else if super::identity::same_refresh_grant(raw, &saved).ok()?
            && grant_version_order(raw, &saved) == Some(Ordering::Greater)
        {
            Some(Changed)
        } else {
            Some(AccountOnly)
        }
    }

    fn desktop_entries(
        vault: &Vault,
        current: Option<&Identity>,
        live: Option<&[u8]>,
        home: &Path,
        data: &Path,
    ) -> Vec<AccountEntry> {
        let current_owner = current.map(Identity::owner);
        let mut entries: Vec<_> = vault
            .accounts
            .iter()
            .map(|(owner, entry)| {
                let quota_identity = verified(owner, entry).ok().map(|id| id.owner());
                let reauth_identity = quota_identity.clone().filter(|_| {
                    find_account(vault, &entry.alias)
                        .is_ok_and(|(resolved, _)| resolved == owner.as_str())
                });
                let active = current_owner.as_ref() == Some(owner);
                let state = live
                    .filter(|_| active)
                    .and_then(|raw| Self::capture_state(vault, owner, raw));
                AccountEntry {
                    login_save_state: state,
                    login_save_binding: state.and_then(|value| {
                        crate::app::login_save_binding(
                            home,
                            data,
                            live?,
                            Some(&entry.raw().ok()?),
                            &["codex", owner, &entry.alias],
                            value,
                        )
                    }),
                    provider: AccountProvider::Codex,
                    alias: entry.alias.clone(),
                    quota_identity,
                    reauth_identity,
                    reauth_pending: entry.reauth_pending.then_some(true),
                    scope: Some(AccountScope::Desktop),
                    codex_home: Some(home_string(home)),
                    email: Some(entry.email.clone()),
                    active,
                    auth_method: None,
                    project_id: None,
                    project_name: None,
                    location: None,
                    user_tier: None,
                }
            })
            .collect();
        if let Some(current) = current.filter(|_| !entries.iter().any(|entry| entry.active)) {
            let state = acct_protocol::LoginSaveState::Unsaved;
            entries.push(AccountEntry {
                login_save_state: Some(state),
                login_save_binding: live.and_then(|raw| {
                    crate::app::login_save_binding(
                        home,
                        data,
                        raw,
                        None,
                        &["codex", &current.owner(), ""],
                        state,
                    )
                }),
                provider: AccountProvider::Codex,
                alias: current.email.clone(),
                quota_identity: Some(current.owner()),
                reauth_identity: None,
                reauth_pending: None,
                scope: Some(AccountScope::Desktop),
                codex_home: Some(home_string(home)),
                email: Some(current.email.clone()),
                active: true,
                auth_method: None,
                project_id: None,
                project_name: None,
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
        let Some(raw) = read_bytes(&self.home.join("auth.json"), true)? else {
            return Ok(None);
        };
        let current = parse_auth(&raw)?;
        Ok(Self::desktop_entries(
            &self.store().load()?,
            Some(&current),
            Some(&raw),
            &self.home,
            &self.data,
        )
        .into_iter()
        .find(|entry| entry.active))
    }

    pub fn inspect(&self) -> Result<Inspection, CoreError> {
        self.inspect_with_vault().map(|(inspection, _)| inspection)
    }

    fn inspect_with_vault(&self) -> Result<(Inspection, Vault), CoreError> {
        let native = self.native_observe(false)?;
        let native_pending = match native.require_clear() {
            Ok(()) => false,
            Err(CoreError::RecoveryRequired(_)) => true,
            Err(error) => return Err(error),
        };
        let live = read_bytes(&self.home.join("auth.json"), true)?;
        let current = live.as_deref().map(parse_auth).transpose()?;
        let vault = self.store().load()?;
        let accounts = AccountsListData {
            accounts: Self::desktop_entries(
                &vault,
                current.as_ref(),
                live.as_deref(),
                &self.home,
                &self.data,
            ),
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
                pending: native_pending || self.journal().pending()?,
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
        let _native = self.native_observe(false)?;
        let live = read_bytes(&self.home.join("auth.json"), true)?;
        let current = live.as_deref().map(parse_auth).transpose()?;
        let mut accounts = Self::desktop_entries(
            &self.store().load()?,
            current.as_ref(),
            live.as_deref(),
            &self.home,
            &self.data,
        );
        if let Some(headless) = headless {
            accounts.extend(headless.list_accounts()?.accounts);
        }
        Ok(AccountsListData { accounts })
    }

    pub fn from_paths(paths: &Paths) -> Result<Self, CoreError> {
        let service = Self::new(&paths.codex_desktop_home, &paths.data_dir)?;
        let root = resolved_root(&paths.codex_accounts_root)?;
        if within(&service.home, &root)
            || within(&root, &service.home)
            || within(&service.data, &root)
            || within(&root, &service.data)
        {
            return Err(CoreError::blocked(
                "Shared Codex home, independent accounts root and account data must not overlap",
            ));
        }
        Ok(service.with_accounts_root(&root))
    }

    pub(crate) fn with_accounts_root(mut self, root: &Path) -> Self {
        self.accounts_root = Some(root.to_path_buf());
        self
    }

    fn require_no_headless_copy(&self, raw: &[u8]) -> Result<(), CoreError> {
        if let Some(root) = &self.accounts_root {
            crate::vault::reject_reparse_or_symlink(root)?;
            Headless::new(root, &self.data, &self.home)?.require_no_headless_copy(None, raw)?;
        }
        Ok(())
    }

    pub(crate) fn query_native_with(
        &self,
        alias: &str,
        expected_home: &Path,
        runner: impl FnOnce(&Path) -> acct_protocol::CodexQuotaEntry,
    ) -> Result<acct_protocol::CodexQuotaEntry, CoreError> {
        let _locks = self.write_native_lock(true)?;
        (self.guard)()?;
        if resolved_root(expected_home)? != self.home {
            return Err(CoreError::blocked("The Codex desktop quota home changed"));
        }
        let path = self.home.join("auth.json");
        let before = read_bytes(&path, false)?.expect("required auth file");
        let owner = parse_auth(&before)?.owner();
        let current = self
            .active_account()?
            .ok_or_else(|| CoreError::blocked("The Codex desktop identity is unavailable"))?;
        if current.alias != alias || current.quota_identity.as_deref() != Some(owner.as_str()) {
            return Err(CoreError::blocked(
                "The Codex desktop account selection changed",
            ));
        }
        self.require_no_headless_copy(&before)?;
        use crate::grant_use::{Fingerprint, GrantUse, Provider};
        let grant = Fingerprint::from_codex_auth(&before)?;
        let mut grant_use = GrantUse::acquire(
            &self.data,
            self.native_fixture_home()?,
            Provider::Codex,
            grant,
        )?;
        grant_use.begin()?;
        let mut result = runner(&self.home);
        if super::quota::definitely_not_dispatched(&result) {
            grant_use.cancel_before_dispatch()?;
            return Ok(result);
        }
        let after = read_bytes(&path, false)?.expect("required auth file");
        if parse_auth(&after)?.owner() != owner {
            return Err(CoreError::blocked(
                "The Codex desktop identity changed during quota query",
            ));
        }
        self.require_no_headless_copy(&after)?;
        let observed = Fingerprint::from_codex_auth(&after)?;
        // Cached quota, even without a fallback reason, proves no new native
        // request. Only a positively completed live RPC can clear this fence.
        let completed = super::quota::confirmed_live_rpc(&result);
        grant_use.finish(Some(observed), completed)?;
        if !completed {
            let reason = result
                .fallback_reason
                .get_or_insert_with(|| "Native quota outcome was not confirmed".into());
            reason.push_str(". The original refresh grant remains fenced; verify this account in its original managed profile before retrying.");
            // Historical values remain available, but this is an unsuccessful
            // live query. The human-readable CLI and desktop must see the
            // recovery warning, not just consumers of fallback_reason.
            result.error = Some(CoreError::RecoveryRequired(
                "The live Codex quota request was not confirmed. Any cached quota is historical, not a new result. The original refresh grant remains fenced. Check the original shared Codex task and its login identity before another provider request; do not retry the uncertain authorization blindly.".into()
            ).error_info());
        }
        // The lock proves the live login, not the author of a historical rollout.
        if result.error.is_none() && result.source == acct_protocol::CodexQuotaSource::LiveRpc {
            result.quota_identity = Some(owner);
        }
        Ok(result)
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

    pub(super) fn native_fixture_home(&self) -> Result<&Path, CoreError> {
        self.accounts_root
            .as_deref()
            .and_then(Path::parent)
            .or_else(|| self.home.parent())
            .ok_or_else(|| CoreError::blocked("Cannot establish native profile lock scope"))
    }
    fn home_resource(&self) -> Result<NativeResource, CoreError> {
        NativeResource::directory(&self.home)
    }
    fn native_resources(&self, roster: bool) -> Result<Vec<NativeResource>, CoreError> {
        let mut resources = vec![self.home_resource()?];
        if roster {
            if let Some(root) = &self.accounts_root {
                resources.push(NativeResource::directory(root)?);
            }
        }
        Ok(resources)
    }
    pub(super) fn native_acquire(&self, roster: bool) -> Result<NativeLockSet, CoreError> {
        let guard = NativeLockSet::acquire(
            &self.data,
            self.native_fixture_home()?,
            &self.native_resources(roster)?,
        )?;
        super::resume_lease::guard_home_use(self)?;
        Ok(guard)
    }
    pub(super) fn native_observe(&self, roster: bool) -> Result<NativeLockSet, CoreError> {
        let guard = NativeLockSet::observe(
            &self.data,
            self.native_fixture_home()?,
            &self.native_resources(roster)?,
        )?;
        super::resume_lease::guard_home_use(self)?;
        Ok(guard)
    }
    fn write_native_lock(&self, roster: bool) -> Result<(OperationLock, NativeLockSet), CoreError> {
        let legacy = self.write_lock()?;
        let native = self.native_acquire(roster)?;
        native.require_clear()?;
        Ok((legacy, native))
    }
    pub(super) fn lifecycle_native(&self) -> Result<NativeLockSet, CoreError> {
        let guard = NativeLockSet::acquire(
            &self.data,
            self.native_fixture_home()?,
            &[
                self.home_resource()?,
                NativeResource::Principal("codex-desktop-lifecycle"),
            ],
        )?;
        super::resume_lease::guard_home_use(self)?;
        Ok(guard)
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
        let source = crate::vault::resolved_path(path)?;
        let live = self.home.join("auth.json");
        // A vault-only import does not reserve the shared native login, but
        // its duplicate-grant scan needs the independently registered root.
        let _native = if within(&source, &live) && within(&live, &source) {
            Some(self.native_acquire(true)?)
        } else if let Some(root) = &self.accounts_root {
            Some(NativeLockSet::acquire(
                &self.data,
                self.native_fixture_home()?,
                &[NativeResource::directory(root)?],
            )?)
        } else {
            None
        };
        if let Some(native) = &_native {
            native.require_clear()?;
        }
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
        self.require_no_headless_copy(&raw)?;
        let store = self.store();
        let mut vault = store.load()?;
        let owner = vault.put_account(&raw, alias.unwrap_or_default(), false)?;
        let alias = vault.accounts[&owner].alias.clone();
        check_alias(&vault, &owner, &alias)?;
        store.save(&vault)?;
        Ok((owner, alias))
    }

    pub(crate) fn login_desktop(
        &self,
        alias: &str,
        json: bool,
        expect_new: bool,
        expected_owner: Option<&str>,
        device_auth: bool,
    ) -> Result<String, CoreError> {
        let binary = resolve_codex(None)?;
        self.login_desktop_checked(alias, expect_new, expected_owner, |stage| {
            native_login(&binary, json, stage, device_auth)
        })
    }

    #[cfg(test)]
    pub(crate) fn login_desktop_with(
        &self,
        alias: &str,
        runner: impl FnOnce(&Path) -> Result<(), CoreError>,
    ) -> Result<String, CoreError> {
        self.login_desktop_checked(alias, false, None, runner)
    }

    pub(crate) fn login_desktop_checked(
        &self,
        alias: &str,
        expect_new: bool,
        expected_owner: Option<&str>,
        runner: impl FnOnce(&Path) -> Result<(), CoreError>,
    ) -> Result<String, CoreError> {
        let _locks = self.write_native_lock(true)?;
        let path = self.home.join("auth.json");
        let before = read_bytes(&path, true)?;
        let store = self.store();
        let mut vault = store.load()?;
        let expected = if vault.accounts.contains_key(alias)
            || vault.accounts.values().any(|entry| entry.alias == alias)
        {
            let (owner, record) = find_account(&vault, alias)?;
            verified(owner, record)?;
            Some((owner.to_owned(), record.alias.clone()))
        } else {
            None
        };
        if expect_new && expected.is_some()
            || expected_owner
                .is_some_and(|owner| expected.as_ref().is_none_or(|(found, _)| owner != found))
        {
            return Err(CoreError::blocked(
                "The Codex login selection changed before authorization",
            ));
        }
        let adding = expected.is_none();
        let owner_before = before
            .as_deref()
            .map(parse_auth)
            .transpose()
            .map_err(|_| {
                CoreError::blocked(
            "Cannot identify the current shared Codex login; resolve it before adding a new grant"
        )
            })?
            .map(|id| id.owner());
        // A new slot never alters the shared login or its saved account. Do not
        // close unrelated running processes or archive their possibly rotating
        // credentials. Reauthorization retains the existing stronger gate.
        if !adding {
            (self.guard)()?;
        }
        if let Some(raw) = before.as_deref().filter(|_| !adding) {
            let live_owner = parse_auth(raw)?.owner();
            let same_owner = expected
                .as_ref()
                .is_some_and(|(owner, _)| owner == &live_owner);
            if archive_current_snapshot(&mut vault, raw, !same_owner)? {
                store.save(&vault)?;
            }
        }
        let stage = tempfile::Builder::new()
            .prefix(".login-")
            .tempdir_in(&self.data)?;
        runner(stage.path())?;
        let raw = read_bytes(&stage.path().join("auth.json"), true)?
            .ok_or(CoreError::LoginNoCredential)?;
        let identity = parse_auth(&raw)?;
        let owner = identity.owner();
        let name = match expected {
            Some((expected_owner, name)) if owner == expected_owner => name,
            Some(_) => {
                return Err(CoreError::CredentialInvalid(
                    "The new Codex login does not match the selected account and workspace".into(),
                ));
            }
            None if owner_before.as_deref() == Some(owner.as_str()) => {
                return Err(CoreError::blocked(
                    "The new authorization selected the current shared Codex identity, not a new account",
                ));
            }
            None if vault.accounts.contains_key(&owner) => {
                return Err(CoreError::blocked(
                    "This Codex identity already has an account alias. Reauthorize that exact account instead",
                ));
            }
            None => alias.to_owned(),
        };
        check_alias(&vault, &owner, &name)?;
        self.require_no_headless_copy(&raw)?;
        if adding {
            let live = read_bytes(&path, true)?;
            let live_owner=live.as_deref().map(parse_auth).transpose().map_err(|_|CoreError::blocked(
                "Cannot identify the current shared Codex login; resolve it before adding a new grant"
            ))?.map(|id|id.owner());
            // Ordinary grant rotation of the unchanged active owner is safe.
            // A different active identity or duplicate refresh grant is not.
            if live_owner != owner_before || live_owner.as_deref() == Some(owner.as_str()) {
                return Err(CoreError::blocked(
                    "The shared Codex identity changed during new account authorization",
                ));
            }
            for current in before.iter().chain(live.iter()) {
                if super::identity::same_refresh_grant(current, &raw)? {
                    return Err(CoreError::blocked(
                        "The new Codex authorization shares a refresh grant with the current login",
                    ));
                }
            }
            for saved in vault.accounts.values() {
                if super::identity::same_refresh_grant(&saved.raw()?, &raw)? {
                    return Err(CoreError::blocked(
                        "The new Codex authorization shares a refresh grant with a saved account",
                    ));
                }
            }
        } else {
            (self.guard)()?;
            if read_bytes(&path, true)? != before {
                return Err(CoreError::blocked(
                    "The shared Codex login changed during authorization. Close it and retry",
                ));
            }
        }
        // This credential was newly produced by the verified native login, not
        // imported from an old snapshot. For reauthorization, preserve the
        // pending marker until the new grant is explicitly applied. A genuinely
        // new inactive slot has no previous authorization to supersede.
        if let Some(entry) = vault.accounts.get_mut(&owner) {
            entry.reauth_pending = false;
        }
        vault.put_account(&raw, &name, true)?;
        vault
            .accounts
            .get_mut(&owner)
            .expect("inserted account")
            .reauth_pending = !adding;
        if let Err(error) = store.save(&vault) {
            let retained = stage.keep();
            return Err(CoreError::LoginSaveFailed(format!(
                "The desktop grant could not be saved; a private recovery profile was retained at {}. {error}",
                retained.display()
            )));
        }
        Ok(owner)
    }

    pub(crate) fn save_if_new(&self) -> Result<Option<String>, CoreError> {
        let _locks = match self.write_native_lock(true) {
            Err(CoreError::PreflightBlocked {
                message,
                details: None,
            }) if message == "Another account operation is already running" => return Ok(None),
            result => result?,
        };
        let path = self.home.join("auth.json");
        let Some(raw) = read_bytes(&path, true)? else {
            return Ok(None);
        };
        self.require_no_headless_copy(&raw)?;
        let identity = parse_auth(&raw)?;
        let owner = identity.owner();
        let store = self.store();
        let mut vault = store.load()?;
        // This command discovers *new accounts*. A later timestamp is not proof
        // that a different refresh grant belongs to the saved authorization.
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
            return Ok(None);
        }
        store.save(&vault)?;
        Ok(Some(alias))
    }

    /// Re-evaluate the expected identity, state and (for an update) original alias while holding
    /// the vault lock. Persist the same bytes that were checked, never a subsequent file read.
    pub(crate) fn save_current_checked(
        &self,
        alias: &str,
        expected: &str,
    ) -> Result<(), CoreError> {
        use acct_protocol::LoginSaveState::{Changed, Unsaved};
        let _locks = self.write_native_lock(true)?;
        let path = self.home.join("auth.json");
        let raw = read_bytes(&path, false)?.expect("required live auth");
        if raw.len() > 2 * 1024 * 1024 {
            return Err(CoreError::InvalidConfig(
                "Authentication file exceeds 2 MiB".into(),
            ));
        }
        self.require_no_headless_copy(&raw)?;
        let owner = parse_auth(&raw)?.owner();
        let store = self.store();
        let mut vault = store.load()?;
        let state = Self::capture_state(&vault, &owner, &raw);
        let old_alias = vault.accounts.get(&owner).map_or("", |a| a.alias.as_str());
        let saved = vault
            .accounts
            .get(&owner)
            .map(|entry| entry.raw())
            .transpose()?;
        if !matches!(state, Some(Unsaved | Changed))
            || state == Some(Changed) && alias != old_alias
            || state
                .and_then(|s| {
                    crate::app::login_save_binding(
                        &self.home,
                        &self.data,
                        &raw,
                        saved.as_deref(),
                        &["codex", &owner, old_alias],
                        s,
                    )
                })
                .as_deref()
                != Some(expected)
        {
            return Err(CoreError::blocked(
                "The shared login or its saved record changed; refresh before saving",
            ));
        }
        check_alias(&vault, &owner, alias)?;
        vault.put_account(&raw, alias, false)?;
        if read_bytes(&path, true)?.as_ref() != Some(&raw) {
            return Err(CoreError::blocked("The shared login changed before saving"));
        }
        store.save(&vault)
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
        self.switch_guarded(target, options, expected, None, None)
    }

    pub(crate) fn switch_intent(
        &self,
        check: &mut crate::app::switch_intent::Check<'_>,
    ) -> Result<SwitchData, CoreError> {
        let request = check.request;
        if request.scope != SwitchScope::Desktop {
            return Err(CoreError::InvalidArgs(
                "Desktop switch intent requires desktop scope".into(),
            ));
        }
        let options = SwitchOptions {
            dry_run: check.dry_run(),
            source_owner: request.source_owner.as_deref(),
            state_backend: request.state_backend,
        };
        self.switch_guarded(&request.target_alias, options, None, None, Some(check))
            .map(|result| result.data)
    }

    pub(crate) fn batch_switch(
        &self,
        check: &mut crate::app::batch_switch::Check<'_>,
        dry_run: bool,
    ) -> Result<(), CoreError> {
        self.switch_guarded(
            check.to,
            SwitchOptions {
                dry_run,
                ..Default::default()
            },
            None,
            Some(check),
            None,
        )
        .map(|_| ())
    }

    fn switch_guarded(
        &self,
        target: &str,
        options: SwitchOptions<'_>,
        expected: Option<(&str, &str)>,
        batch: Option<&mut crate::app::batch_switch::Check<'_>>,
        single: Option<&mut crate::app::switch_intent::Check<'_>>,
    ) -> Result<SwitchResult, CoreError> {
        let _legacy = if options.dry_run {
            OperationLock::acquire_existing_shared(&self.data)?
        } else {
            Some(self.write_lock()?)
        };
        self.journal().require_clear()?;
        let native = if options.dry_run {
            self.native_observe(true)?
        } else {
            self.native_acquire(true)?
        };
        native.require_clear()?;
        (self.guard)()?;
        let intent_home = single
            .as_ref()
            .map(|_| crate::native_lock::object_fingerprint(&self.home))
            .transpose()?;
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
        let saved = account.raw()?;
        // A single-switch intent is stricter than the legacy handwritten CLI:
        // only an exact alias can select the target; same-owner activation is
        // an explicit application of its pending saved reauthorization.
        let intent_accounts = if let Some(check) = single.as_ref() {
            let current_owner = current.owner();
            if account.alias != check.request.target_alias
                || if check.request.apply_saved {
                    current_owner != owner || !account.reauth_pending
                } else {
                    current_owner == owner
                }
            {
                return Err(CoreError::blocked(
                    "The selected desktop switch intent no longer matches the current account and saved authorization",
                ));
            }
            let current_record = vault.accounts.get(&current_owner);
            let source_saved = if let Some(entry) = current_record {
                verified(&current_owner, entry)?;
                Some(entry.raw()?)
            } else {
                None
            };
            let home = home_string(&self.home);
            let source = SwitchIntentAccount {
                alias: current_record
                    .map_or_else(|| current.email.clone(), |entry| entry.alias.clone()),
                owner: current_owner,
                home: home.clone(),
                saved: current_record.is_some(),
                reauth_pending: current_record.is_some_and(|entry| entry.reauth_pending),
                email: Some(current.email.clone()),
            };
            let target = SwitchIntentAccount {
                alias: alias.clone(),
                owner: account_identity.owner(),
                home,
                saved: true,
                reauth_pending: account.reauth_pending,
                email: Some(account_identity.email.clone()),
            };
            Some((source, target, source_saved))
        } else {
            None
        };
        if let Some(check) = batch {
            let rows = Self::desktop_entries(
                &vault,
                Some(&current),
                Some(current_raw),
                &self.home,
                &self.data,
            );
            let source = rows
                .iter()
                .find(|a| a.alias == check.from && a.active)
                .ok_or_else(|| CoreError::blocked("The source desktop alias changed"))?;
            let destination = rows
                .iter()
                .find(|a| a.alias == check.to && !a.active)
                .ok_or_else(|| CoreError::blocked("The target desktop alias changed"))?;
            if !matches!(
                source.login_save_state,
                Some(acct_protocol::LoginSaveState::Saved | acct_protocol::LoginSaveState::Changed)
            ) {
                return Err(CoreError::blocked(
                    "The source desktop grant is not bound to its saved slot; resolve it on the device",
                ));
            }
            let source_saved = find_account(&vault, check.from)?.1.raw()?;
            // Snapshot the workspace/config too: the accepted preview must
            // not migrate a different workspace between the same two owners.
            let config_binding = serde_json::to_vec(&config)
                .map_err(|_| CoreError::Internal("Invalid workspace configuration".into()))?;
            check.observe(
                source.clone(),
                destination.clone(),
                Some(state.kind),
                &[
                    current_raw,
                    &source_saved,
                    &saved,
                    state_raw,
                    &config_binding,
                    before.vault.as_deref().unwrap_or_default(),
                ],
            )?;
        }
        let auth = if current.owner() == owner && !account.reauth_pending {
            if saved == *current_raw {
                current_raw.as_slice()
            } else if !super::identity::same_refresh_grant(current_raw, &saved)? {
                return Err(unrelated_shared_grants());
            } else {
                match grant_version_order(current_raw, &saved) {
                    Some(Ordering::Greater) => current_raw.as_slice(),
                    Some(Ordering::Less) => saved.as_slice(),
                    _ => {
                        return Err(CoreError::blocked(
                            "The live and saved Codex grants have incomparable versions. Reauthorize the intended account",
                        ));
                    }
                }
            }
        } else {
            saved.as_slice()
        };
        // A desktop activation must not publish a grant owned by a managed
        // isolated profile, even if the live desktop currently uses another one.
        self.require_no_headless_copy(auth)?;
        // Never let the old shared file overwrite a newly authorized grant.
        archive_current_snapshot(&mut vault, current_raw, true)?;
        let target = account_identity.owner();
        vault
            .accounts
            .get_mut(&target)
            .expect("verified account")
            .reauth_pending = false;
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
            auth: Some(auth.to_vec()),
            state: Some(state.encode(&prepared.state, state_raw)?),
            vault: Some(store.encode(&vault)?),
        };
        (self.guard)()?;
        if paths.read()? != before || config_version(&self.home)? != config {
            return Err(CoreError::blocked(
                "Codex files changed during switch preparation",
            ));
        }
        if let Some(check) = single {
            let (source, target, source_saved) = intent_accounts.expect("intent accounts captured");
            let home = intent_home.expect("intent home captured");
            if crate::native_lock::object_fingerprint(&self.home)? != home {
                return Err(CoreError::blocked(
                    "The physical Codex home changed during switch preparation",
                ));
            }
            let config_binding = serde_json::to_vec(&config)
                .map_err(|_| CoreError::Internal("Invalid workspace configuration".into()))?;
            // Bind only the actual inputs read inside this guarded transaction,
            // plus the chosen auth and effective workspace source/backend. The
            // encoded output vault may use randomized encryption and is not a
            // stable cross-preview input version.
            check.observe(
                Some(source),
                target,
                Some(state.kind),
                Some(prepared.source_owner.clone()),
                &[
                    Some(home.as_slice()),
                    Some(current_raw.as_slice()),
                    source_saved.as_deref(),
                    Some(saved.as_slice()),
                    before.vault.as_deref(),
                    Some(state_raw.as_slice()),
                    Some(config_binding.as_slice()),
                    after.auth.as_deref(),
                ],
            )?;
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
        let home_resource = self.home_resource()?;
        native.mark_pending_for(&home_resource)?;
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
            // The switch established the exact native fence before beginning
            // its journal; immediate rollback runs under that same guard.
            if !journal.recover(&self.home, &store.path, true, || Ok(()))? {
                return Err(CoreError::RecoveryRequired("The native switch could not confirm rollback; its pending ownership was preserved".into()));
            }
            journal.require_clear()?;
            native.clear_pending_for(&home_resource)?;
            return Err(error);
        }
        journal.finish()?;
        journal.require_clear()?;
        native.clear_pending_for(&home_resource)?;
        Ok(result)
    }

    pub fn recover(&self) -> Result<RecoverData, CoreError> {
        self.recover_impl(None)
    }

    pub(crate) fn recover_reviewed(&self, binding: &str) -> Result<RecoverData, CoreError> {
        self.recover_impl(Some(binding))
    }

    fn recover_impl(&self, expected_review: Option<&str>) -> Result<RecoverData, CoreError> {
        let _lock = OperationLock::acquire(&self.data)?;
        // An owned pending fence admits recovery only; a different data
        // directory cannot bypass the native journal after a crash.
        let native = self.native_acquire(false)?;
        let home_resource = self.home_resource()?;
        if let Err(error) = native.require_recovery_scope_for(&home_resource) {
            if super::resume_lease::has_record(self) {
                return Err(super::resume_lease::blocked());
            }
            return Err(error);
        }
        if let Some(binding) = expected_review {
            crate::app::recovery_inspect::verify_review_binding(
                &self.data,
                AccountProvider::Codex,
                &native,
                binding,
            )?;
        }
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
            journal.recover(&self.home, &self.store().path, false, || {
                native.mark_pending_for(&home_resource)
            })?
        };
        journal.require_clear()?;
        native.clear_pending_for(&home_resource)?;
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

/// Desktop lifecycle operates on the OS user's ordinary GUI, not a caller-
/// selected CLI home. Only an unambiguous default home can bind that action;
/// unrelated isolated homes remain independently usable.
pub(super) fn lifecycle_service(
    paths: &Paths,
    os_profile: &Path,
    codex_home_env: Option<&Path>,
    profile_overrides: &[&Path],
) -> Result<Service, CoreError> {
    let os_profile = resolved_root(os_profile)?;
    let default = resolved_root(&os_profile.join(".codex"))?;
    // Direct desktop launchers inherit HOME (and USERPROFILE on Windows).
    // An explicit --codex-home matching the default is not sufficient if the
    // inherited profile points somewhere else. Never launch the ambiguous GUI
    // while merely holding the default home's resource lock.
    for value in profile_overrides {
        if !value.is_absolute() {
            return Err(CoreError::blocked(
                "The inherited HOME or USERPROFILE is not an absolute OS user profile; correct it before Codex desktop Start/Stop",
            ));
        }
        let actual = resolved_root(value)?;
        if !within(&actual, &os_profile) || !within(&os_profile, &actual) {
            return Err(CoreError::blocked(
                "The inherited HOME or USERPROFILE differs from the real OS user profile; remove that override before Codex desktop Start/Stop",
            ));
        }
    }
    let requested = resolved_root(&paths.codex_desktop_home)?;
    if !within(&requested, &default) || !within(&default, &requested) {
        return Err(CoreError::blocked(
            "Codex desktop Start/Stop requires the OS user's default Codex home; a custom home cannot select the GUI",
        ));
    }
    if let Some(env_home) = codex_home_env {
        if !env_home.is_absolute() {
            return Err(CoreError::blocked(
                "CODEX_HOME does not identify the default Codex desktop home",
            ));
        }
        let env_home = resolved_root(env_home)?;
        if !within(&env_home, &default) || !within(&default, &env_home) {
            return Err(CoreError::blocked(
                "CODEX_HOME differs from the default Codex desktop home; remove that override before Start/Stop",
            ));
        }
    }
    Service::new(&default, &paths.data_dir)
}

fn default_lifecycle_service(paths: &Paths) -> Result<Service, CoreError> {
    let home = std::env::var_os("HOME");
    #[cfg(windows)]
    let userprofile = std::env::var_os("USERPROFILE");
    #[cfg(not(windows))]
    let userprofile: Option<std::ffi::OsString> = None;
    let inherited = [home.as_deref(), userprofile.as_deref()]
        .into_iter()
        .flatten()
        .map(Path::new)
        .collect::<Vec<_>>();
    lifecycle_service(
        paths,
        &crate::paths::os_home()?,
        std::env::var_os("CODEX_HOME").as_deref().map(Path::new),
        &inherited,
    )
}

pub(super) fn service_codex_status_with(
    paths: &Paths,
    inventory: impl FnOnce() -> Result<Vec<u32>, CoreError>,
    version: impl FnOnce() -> Option<String>,
) -> Result<ServiceData, CoreError> {
    let pids = inventory()?;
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
    Ok(ServiceData {
        action: ServiceAction::Status,
        service: ServiceHealth {
            name: "codex".into(),
            running: !pids.is_empty(),
        },
        version: version(),
        logs: Vec::new(),
        details: Some(details),
    })
}

pub fn service_codex(paths: &Paths, action: ServiceAction) -> Result<ServiceData, CoreError> {
    let (pids, version, details) = match action {
        ServiceAction::Status => {
            return service_codex_status_with(paths, codex_processes, || {
                resolve_codex(None)
                    .and_then(|binary| codex_version(&binary))
                    .ok()
            })
        }
        ServiceAction::Stop => {
            let service = default_lifecycle_service(paths)?;
            let _legacy = OperationLock::acquire(&service.data)?;
            let _native = service.lifecycle_native()?;
            // Stopping the GUI is a prerequisite for recovering an owned
            // pending switch; it never clears pending state or credentials.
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
            let service = default_lifecycle_service(paths)?;
            let _lock = service.write_lock()?;
            let native = service.lifecycle_native()?;
            native.require_clear()?;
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
            ));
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

fn grant_version_order(left: &[u8], right: &[u8]) -> Option<Ordering> {
    known_refreshed_at(left)
        .zip(known_refreshed_at(right))
        .map(|(left, right)| left.cmp(&right))
}

fn unrelated_shared_grants() -> CoreError {
    CoreError::blocked(
        "The current shared Codex login and its saved account use different authorizations. Reauthorize the saved account explicitly before switching",
    )
}

fn archive_current_snapshot(
    vault: &mut Vault,
    raw: &[u8],
    strict: bool,
) -> Result<bool, CoreError> {
    let id = parse_auth(raw)?;
    let owner = id.owner();
    if let Some(entry) = vault.accounts.get(&owner) {
        let saved = entry.raw()?;
        if entry.reauth_pending || saved == raw {
            return Ok(false);
        }
        // A timestamp orders snapshots only within a known authorization.
        // Switching must not silently discard an independent live grant, nor
        // archive it over the previously saved grant of the same owner.
        if !super::identity::same_refresh_grant(raw, &saved)? {
            return if strict {
                Err(unrelated_shared_grants())
            } else {
                Ok(false)
            };
        }
        match grant_version_order(raw, &saved) {
            Some(Ordering::Less) => return Ok(false),
            Some(Ordering::Greater) => {}
            _ if strict => {
                return Err(CoreError::blocked(
                    "The live and saved Codex grants have incomparable versions. Reauthorize the intended account",
                ));
            }
            _ => return Ok(false),
        }
        vault.put_account(raw, "", true)?;
    } else {
        let base = if id.email.starts_with('-')
            || id.email.trim() != id.email
            || id.email.chars().any(char::is_control)
        {
            "codex"
        } else {
            id.email.as_str()
        };
        let mut alias = base.to_owned();
        for suffix in 2.. {
            if check_alias(vault, &owner, &alias).is_ok() {
                break;
            }
            alias = format!("{base} ({suffix})");
        }
        vault.put_account(raw, &alias, true)?;
    }
    Ok(true)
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
