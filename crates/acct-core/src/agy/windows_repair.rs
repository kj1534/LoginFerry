//! Explicit, local Windows file-only repair. It never picks an outgoing
//! credential, accesses Credential Manager, or stops a process. Recovery is
//! distinct from a normal switch and retains its own encrypted journal.
use crate::{paths::Paths, CoreError};
use acct_protocol::agy_repair::{AgyRepairPlan, AgyRepairResult, AgyRepairTargetsData};

#[cfg(not(windows))]
fn unsupported() -> CoreError {
    CoreError::blocked("AGY file-only conflict repair is available only on Windows")
}

pub fn list_repair_targets(paths: &Paths) -> Result<AgyRepairTargetsData, CoreError> {
    #[cfg(windows)]
    {
        implementation::list(paths)
    }
    #[cfg(not(windows))]
    {
        let _ = paths;
        Err(unsupported())
    }
}
pub fn prepare_repair(paths: &Paths, credential_id: &str) -> Result<AgyRepairPlan, CoreError> {
    #[cfg(windows)]
    {
        use super::windows::*;
        implementation::prepare(
            paths,
            credential_id,
            &RealWindowsCredStore,
            &RealWindowsProcessControl::default(),
            StorageMode::current(),
            configured_file_mode,
        )
    }
    #[cfg(not(windows))]
    {
        let _ = (paths, credential_id);
        Err(unsupported())
    }
}
pub fn apply_repair(paths: &Paths, reviewed_binding: &str) -> Result<AgyRepairResult, CoreError> {
    #[cfg(windows)]
    {
        use super::windows::*;
        implementation::apply(
            paths,
            reviewed_binding,
            &RealWindowsCredStore,
            &RealWindowsProcessControl::default(),
            StorageMode::current(),
            configured_file_mode,
        )
    }
    #[cfg(not(windows))]
    {
        let _ = (paths, reviewed_binding);
        Err(unsupported())
    }
}

#[cfg(any(windows, test))]
pub(super) use implementation::recover_pending_locked;

#[cfg(any(windows, test))]
mod implementation {
    use super::*;
    use crate::agy::slots::{
        self, AccountStatus, ActiveAgyRecord, AgyAccount, AgyCredentialSlot, AgyOAuthTokenFile,
        AgyStore, AgyVault, AuthMethod, CredentialHealth,
    };
    use crate::agy::windows::{
        self, ConfiguredFileMode, StorageMode, WindowsCredStore, WindowsProcessControl,
        UNIFIED_CLI_PATH, UNIFIED_DESKTOP_PATH,
    };
    use crate::agy::{
        self, AgyTransactionPayload, AgyTransactionRecord, AgyTxPhase, SavedAppStorageValue,
    };
    use crate::{
        app::batch_switch,
        vault::{
            atomic_write, decode_json, encode_json, read_bytes, resolved_path, OperationLock,
            VaultCrypto,
        },
    };
    use acct_protocol::agy_repair::{AgyRepairHealth, AgyRepairTarget};
    use acct_protocol::{valid_agy_project_id, AgyCredentialConflict, AgyCredentialSource};
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};
    use std::{
        path::{Path, PathBuf},
        time::{SystemTime, UNIX_EPOCH},
    };

    const PLATFORM: &str = "windows-unified-file-only-repair";
    const REVIEW_FILE: &str = "agy-repair-review.dpapi";
    const TTL: u64 = 300;
    const NONE: &str = "No eligible exact saved AGY grant was selected";
    const DRIFT: &str = "AGY repair review expired, was already used, or its exact target or local state changed; inspect again";
    const STOP: &str = "Close Antigravity Desktop, every language server, and AGY CLI session before repairing; LoginFerry will not stop them";

    fn blocked(message: &str) -> CoreError {
        CoreError::blocked(message)
    }
    fn clock() -> Result<u64, CoreError> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|v| v.as_secs())
            .map_err(|_| blocked("Cannot determine the local repair review time"))
    }
    fn valid_hex(s: &str) -> bool {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
    fn valid_id(s: &str) -> bool {
        s.len() == 36
            && s.bytes().enumerate().all(|(i, b)| {
                if [8, 13, 18, 23].contains(&i) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
    }
    fn location(token: &AgyOAuthTokenFile) -> Option<&str> {
        token.effective_location().filter(|v| {
            ["global", "us", "eu"]
                .iter()
                .any(|x| v.eq_ignore_ascii_case(x))
        })
    }
    fn known_token(token: &AgyOAuthTokenFile) -> bool {
        !slots::token_sub(token).starts_with("unverified:")
            && !slots::token_sub(token).trim().is_empty()
            && !token.id_token_email.trim().is_empty()
            && !token.id_token_email.chars().any(char::is_control)
            && !token.token.refresh_token.trim().is_empty()
            && token.region_is_consistent()
            && match token.auth_method.as_ref() {
                Some(AuthMethod::Consumer) => token.project_id.is_none(),
                Some(AuthMethod::Business | AuthMethod::Gcp) => {
                    token
                        .project_id
                        .as_deref()
                        .is_some_and(valid_agy_project_id)
                        && location(token).is_some()
                }
                _ => false,
            }
    }
    fn same_grant_identity(a: &AgyOAuthTokenFile, b: &AgyOAuthTokenFile) -> bool {
        known_token(a)
            && known_token(b)
            && slots::token_sub(a) == slots::token_sub(b)
            && a.id_token_email.eq_ignore_ascii_case(&b.id_token_email)
            && a.auth_method == b.auth_method
            && a.project_id == b.project_id
            && match (location(a), location(b)) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                (None, None) => true,
                _ => false,
            }
            && !a
                .license_type
                .as_deref()
                .zip(b.license_type.as_deref())
                .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !a.eq_ignore_ascii_case(b))
    }
    fn account_for<'a>(vault: &'a AgyVault, slot: &AgyCredentialSlot) -> Option<&'a AgyAccount> {
        let mut matches = vault.accounts.iter().filter(|a| a.sub == slot.account_sub);
        let found = matches.next()?;
        matches.next().is_none().then_some(found)
    }
    fn target_row(vault: &AgyVault, slot: &AgyCredentialSlot) -> Option<AgyRepairTarget> {
        if !valid_id(&slot.credential_id) {
            return None;
        }
        let account = account_for(vault, slot)?;
        let alias = slot.alias(account);
        if alias.is_empty() || alias.trim() != alias || alias.chars().any(char::is_control) {
            return None;
        }
        let token = &slot.token_payload;
        let health = match slot.health {
            CredentialHealth::Valid => AgyRepairHealth::Valid,
            CredentialHealth::Unverified => AgyRepairHealth::Unverified,
            CredentialHealth::Revoked => AgyRepairHealth::Revoked,
        };
        let reason = if account.disabled
            || account.status == AccountStatus::Revoked
            || health == AgyRepairHealth::Revoked
        {
            Some("Saved grant is disabled or revoked")
        } else if !known_token(token)
            || slot.account_sub != slots::token_sub(token)
            || !account.email.eq_ignore_ascii_case(&token.id_token_email)
            || slot.refresh_hash != slots::refresh_hash(token)
        {
            Some("Saved identity or billing route is incomplete or inconsistent")
        } else if vault
            .credentials
            .iter()
            .filter(|s| {
                s.credential_id == slot.credential_id || s.refresh_hash == slot.refresh_hash
            })
            .count()
            != 1
        {
            Some("Saved grant identity is not unique")
        } else if !vault.pending_refresh.is_empty() {
            Some("Resolve pending AGY grant rotation before repairing")
        } else {
            None
        };
        Some(AgyRepairTarget {
            credential_id: slot.credential_id.clone(),
            alias: alias.to_owned(),
            auth_method: match token.auth_method {
                Some(AuthMethod::Consumer | AuthMethod::Business | AuthMethod::Gcp) => {
                    token.auth_method_str().map(str::to_owned)
                }
                _ => None,
            },
            project_id: token
                .project_id
                .as_ref()
                .filter(|v| valid_agy_project_id(v))
                .cloned(),
            location: location(token).map(str::to_owned),
            health,
            eligible: reason.is_none(),
            reason: reason.map(str::to_owned),
        })
    }
    fn targets(vault: &AgyVault) -> Vec<AgyRepairTarget> {
        let mut rows: Vec<_> = vault
            .credentials
            .iter()
            .filter_map(|slot| target_row(vault, slot))
            .collect();
        // A review UI cannot distinguish two eligible grants with precisely
        // identical visible metadata. Do not silently choose a preferred slot.
        let mut duplicates = vec![false; rows.len()];
        for (i, a) in rows.iter().enumerate() {
            for (j, b) in rows.iter().enumerate().skip(i + 1) {
                if a.eligible
                    && b.eligible
                    && a.alias.eq_ignore_ascii_case(&b.alias)
                    && a.auth_method == b.auth_method
                    && a.project_id == b.project_id
                    && a.location == b.location
                    && a.health == b.health
                {
                    duplicates[i] = true;
                    duplicates[j] = true;
                }
            }
        }
        for (row, dup) in rows.iter_mut().zip(duplicates) {
            if dup {
                row.eligible = false;
                row.reason = Some(
                    "More than one saved grant has the same displayed identity and billing route"
                        .into(),
                );
            }
        }
        rows
    }
    pub(super) fn list(paths: &Paths) -> Result<AgyRepairTargetsData, CoreError> {
        let _lock = OperationLock::acquire_existing_shared(&paths.data_dir)?;
        let vault = AgyStore::new(paths).load_readonly()?.unwrap_or_default();
        Ok(AgyRepairTargetsData {
            targets: targets(&vault),
        })
    }
    fn target(
        vault: &AgyVault,
        id: &str,
    ) -> Result<(AgyRepairTarget, AgyCredentialSlot), CoreError> {
        if !valid_id(id) {
            return Err(blocked(NONE));
        }
        let row = targets(vault)
            .into_iter()
            .find(|r| r.credential_id == id && r.eligible)
            .ok_or_else(|| blocked(NONE))?;
        let slot = vault.slot(id).ok_or_else(|| blocked(NONE))?.clone();
        Ok((row, slot))
    }
    // The existing journal already names the explicitly chosen exact ID. New
    // archives can have an identical display alias; never re-select by alias.
    fn journal_target(vault: &AgyVault, id: &str) -> Result<AgyCredentialSlot, CoreError> {
        let slot = vault.slot(id).ok_or_else(|| blocked(NONE))?;
        if !target_row(vault, slot).is_some_and(|r| r.eligible) {
            return Err(blocked(NONE));
        }
        Ok(slot.clone())
    }

    struct Local<'a> {
        processes: &'a dyn WindowsProcessControl,
        mode: StorageMode,
        configured: &'a dyn Fn() -> ConfiguredFileMode,
    }
    impl Local<'_> {
        fn idle(&self, paths: &Paths) -> Result<(), CoreError> {
            if self.mode != StorageMode::FileOnly
                || (self.configured)().matches(self.mode) != Some(true)
            {
                return Err(blocked(
                    "AGY repair requires matching process and user file-only storage configuration",
                ));
            }
            // Even an orphaned relevant process (not in a desktop tree) is a
            // writer risk. Never use the termination API in this operation.
            if !self.processes.list_processes()?.is_empty() {
                return Err(blocked(STOP));
            }
            // WCM is outside this explicitly selected file-only scope.
            // No read, absence check, migration or cleanup is authorized.
            for path in [
                "antigravity-cli/antigravity-oauth-token",
                "jetski-standalone-oauth-token",
            ] {
                let path = paths.gemini_dir().join(path);
                crate::vault::reject_reparse_or_symlink(&path)?;
                match std::fs::symlink_metadata(&path){Ok(_)=>return Err(blocked("Previous AGY credential layout is also present; preserve all sources and resolve it locally")),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},Err(e)=>return Err(e.into())}
            }
            Ok(())
        }
    }
    fn vault_path(paths: &Paths) -> PathBuf {
        paths.data_dir.join(if cfg!(windows) {
            "agy-vault.dpapi"
        } else {
            "agy-vault.json"
        })
    }
    fn required_bytes(path: &Path) -> Result<Vec<u8>, CoreError> {
        read_bytes(path, true)?
            .ok_or_else(|| blocked("The exact required AGY credential source is missing"))
    }
    fn file_paths(paths: &Paths) -> [PathBuf; 2] {
        [
            paths.gemini_dir().join(UNIFIED_CLI_PATH),
            paths.gemini_dir().join(UNIFIED_DESKTOP_PATH),
        ]
    }
    fn sources(paths: &Paths) -> Result<[Vec<u8>; 2], CoreError> {
        let [cli, desktop] = file_paths(paths);
        Ok([required_bytes(&cli)?, required_bytes(&desktop)?])
    }
    fn app_bytes(paths: &Paths) -> Result<Option<Vec<u8>>, CoreError> {
        paths
            .agy_app_storage_path()
            .map(|p| read_bytes(&p, true))
            .transpose()
            .map(Option::flatten)
    }
    fn hash_part(h: &mut Sha256, b: &[u8]) {
        h.update((b.len() as u64).to_be_bytes());
        h.update(b);
    }
    fn hash_path(h: &mut Sha256, p: &Path) -> Result<(), CoreError> {
        hash_part(h, resolved_path(p)?.as_os_str().as_encoded_bytes());
        Ok(())
    }
    struct Snapshot {
        vault: AgyVault,
        target: AgyRepairTarget,
        slot: AgyCredentialSlot,
        raw: [Vec<u8>; 2],
        app: Option<Vec<u8>>,
        vault_raw: Vec<u8>,
        conflicts: Vec<AgyCredentialConflict>,
        digest: String,
    }
    fn inspect(paths: &Paths, id: &str, local: &Local<'_>) -> Result<Snapshot, CoreError> {
        local.idle(paths)?;
        agy::require_tx_clear(&paths.data_dir)?;
        let store = AgyStore::new(paths);
        let vault_raw = required_bytes(&vault_path(paths))?;
        let vault = store.load_readonly()?.ok_or_else(|| blocked(NONE))?;
        let (target, slot) = target(&vault, id)?;
        let raw = sources(paths)?;
        let cli = slots::parse_cli_token(&raw[0])?;
        let desktop = slots::parse_cli_token(&raw[1])?;
        if !known_token(&cli) || !known_token(&desktop) {
            return Err(blocked("Both conflicting sources must have a known, internally consistent account and billing route; preserve them and reauthorize if needed"));
        }
        let conflicts = windows::credential_conflicts(&[
            (AgyCredentialSource::UnifiedCli, &cli),
            (AgyCredentialSource::UnifiedDesktop, &desktop),
        ]);
        if conflicts.is_empty() {
            return Err(blocked(
                "The unified AGY files no longer conflict; no repair is needed",
            ));
        }
        if slots::refresh_hash(&cli) == slots::refresh_hash(&desktop) {
            return Err(blocked("One refresh grant has contradictory identity or billing metadata; it cannot safely be split into independent saved grants"));
        }
        store.check_switch_idle(&vault, &slot.credential_id)?;
        for token in [&cli, &desktop] {
            for saved in vault
                .credentials
                .iter()
                .filter(|s| s.refresh_hash == slots::refresh_hash(token))
            {
                let _idle = store.check_slot_idle(&saved.credential_id)?;
            }
        }
        // Prove every source can be retained before a confirmation is issued.
        let mut candidate = vault.clone();
        archive(&mut candidate, &[cli, desktop], &slot)?;
        let app = app_bytes(paths)?;
        let _ = agy::read_app_storage(paths)?;
        if app_bytes(paths)? != app
            || required_bytes(&vault_path(paths))? != vault_raw
            || sources(paths)? != raw
        {
            return Err(blocked(DRIFT));
        }
        local.idle(paths)?;
        let mut h = Sha256::new();
        h.update(b"loginferry-agy-file-only-repair-v2\0");
        hash_part(&mut h, &batch_switch::machine()?);
        hash_part(&mut h, &batch_switch::principal()?);
        hash_path(&mut h, &paths.data_dir)?;
        hash_path(&mut h, &paths.gemini_dir())?;
        for p in file_paths(paths) {
            hash_path(&mut h, &p)?;
        }
        hash_part(&mut h, id.as_bytes());
        hash_part(&mut h, &vault_raw);
        for b in &raw {
            hash_part(&mut h, b);
        }
        if let Some(path) = paths.agy_app_storage_path() {
            h.update([1]);
            hash_path(&mut h, &path)?;
        } else {
            h.update([0]);
        }
        match &app {
            Some(bytes) => {
                h.update([1]);
                hash_part(&mut h, bytes);
            }
            None => h.update([0]),
        }
        Ok(Snapshot {
            vault,
            target,
            slot,
            raw,
            app,
            vault_raw,
            conflicts,
            digest: format!("{:x}", h.finalize()),
        })
    }
    /// Preserve each distinct known grant. Never attach a new refresh grant to
    /// an old active slot or rewrite an existing saved grant even if its hash
    /// matches. The original raw source is kept in the encrypted transaction.
    fn archive(
        vault: &mut AgyVault,
        sources: &[AgyOAuthTokenFile; 2],
        target: &AgyCredentialSlot,
    ) -> Result<u32, CoreError> {
        let mut count = 0;
        for token in sources {
            let sub = slots::token_sub(token);
            let hash = slots::refresh_hash(token);
            let mut matches = vault.credentials.iter().filter(|s| s.refresh_hash == hash);
            if let Some(existing) = matches.next() {
                if matches.next().is_some()
                    || existing.account_sub != sub
                    || !same_grant_identity(&existing.token_payload, token)
                {
                    return Err(blocked("A conflicting source matches an ambiguous or inconsistent saved refresh grant; no saved grant was overwritten"));
                }
                if existing.credential_id != target.credential_id {
                    count += 1;
                }
                continue;
            }
            if vault
                .accounts
                .iter()
                .any(|a| a.sub == sub && !a.email.eq_ignore_ascii_case(&token.id_token_email))
            {
                return Err(blocked(
                    "A conflicting source disagrees with an existing saved identity",
                ));
            }
            vault.archive_outgoing_slot(&sub, None, token.clone())?;
            count += 1;
        }
        Ok(count)
    }

    fn verify_preserved(vault: &AgyVault, raw: &[Vec<u8>; 2]) -> Result<(), CoreError> {
        for bytes in raw {
            let token = slots::parse_cli_token(bytes)?;
            let mut matching = vault
                .credentials
                .iter()
                .filter(|s| s.refresh_hash == slots::refresh_hash(&token));
            let saved = matching.next().ok_or_else(|| {
                blocked("An original AGY grant is missing from the saved repair archives")
            })?;
            if matching.next().is_some()
                || saved.account_sub != slots::token_sub(&token)
                || !same_grant_identity(&saved.token_payload, &token)
            {
                return Err(blocked(
                    "An original AGY grant could not be uniquely confirmed in the repair archives",
                ));
            }
        }
        Ok(())
    }

    fn recovery_digest(
        paths: &Paths,
        id: &str,
        raw: &[Vec<u8>; 2],
        target: &[u8],
    ) -> Result<String, CoreError> {
        let mut h = Sha256::new();
        h.update(b"loginferry-agy-file-only-repair-recovery-v2\0");
        hash_part(&mut h, &batch_switch::machine()?);
        hash_part(&mut h, &batch_switch::principal()?);
        hash_path(&mut h, &paths.data_dir)?;
        hash_path(&mut h, &paths.gemini_dir())?;
        if let Some(p) = paths.agy_app_storage_path() {
            h.update([1]);
            hash_path(&mut h, &p)?;
        } else {
            h.update([0]);
        }
        hash_part(&mut h, id.as_bytes());
        for source in raw {
            hash_part(&mut h, source);
        }
        hash_part(&mut h, target);
        Ok(format!("{:x}", h.finalize()))
    }

    #[derive(Default, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ReviewLedger {
        high_water: u64,
        active: Option<Review>,
        #[serde(default)]
        recovery_digest: Option<String>,
    }
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Review {
        nonce: String,
        digest: String,
        target_id: String,
        issued: u64,
    }
    impl ReviewLedger {
        fn load(store: &AgyStore<'_>) -> Result<Self, CoreError> {
            let ledger = match read_bytes(&store.paths.data_dir.join(REVIEW_FILE), true)? {
                Some(raw) => {
                    decode_json::<Self>(&store.crypto.decrypt(&raw)?, "AGY repair review")?
                }
                None => Self::default(),
            };
            if ledger
                .recovery_digest
                .as_ref()
                .is_some_and(|d| !valid_hex(d))
                || ledger.active.as_ref().is_some_and(|r| {
                    !valid_hex(&r.nonce)
                        || !valid_hex(&r.digest)
                        || !valid_id(&r.target_id)
                        || r.issued > ledger.high_water
                })
            {
                return Err(blocked("AGY repair review record is invalid"));
            }
            Ok(ledger)
        }
        fn save(&self, store: &AgyStore<'_>) -> Result<(), CoreError> {
            atomic_write(
                &store.paths.data_dir.join(REVIEW_FILE),
                &store.crypto.encrypt(&encode_json(self)?)?,
            )
        }
        fn current(&self, nonce: &str, now: u64) -> Option<&Review> {
            self.active.as_ref().filter(|r| {
                r.nonce == nonce
                    && now >= self.high_water
                    && now.checked_sub(r.issued).is_some_and(|age| age <= TTL)
            })
        }
    }
    fn new_nonce() -> Result<String, CoreError> {
        use ring::rand::{SecureRandom, SystemRandom};
        let mut bytes = [0u8; 32];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| CoreError::Internal("Cannot generate AGY repair review".into()))?;
        Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
    }
    pub(super) fn prepare(
        paths: &Paths,
        id: &str,
        _cred: &dyn WindowsCredStore,
        processes: &dyn WindowsProcessControl,
        mode: StorageMode,
        configured: impl Fn() -> ConfiguredFileMode,
    ) -> Result<AgyRepairPlan, CoreError> {
        let local = Local {
            processes,
            mode,
            configured: &configured,
        };
        let store = AgyStore::new(paths);
        let _lock = store.lock_clear()?;
        let native = slots::native_lease(paths, slots::SharedNativeScope::Windows, false)?;
        native.require_clear()?;
        let snapshot = inspect(paths, id, &local)?;
        let now = clock()?;
        let mut ledger = ReviewLedger::load(&store)?;
        if now < ledger.high_water {
            return Err(blocked(DRIFT));
        }
        let nonce = new_nonce()?;
        ledger.high_water = now;
        ledger.recovery_digest = None;
        ledger.active = Some(Review {
            nonce: nonce.clone(),
            digest: snapshot.digest,
            target_id: id.into(),
            issued: now,
        });
        ledger.save(&store)?;
        Ok(AgyRepairPlan {
            target: snapshot.target,
            conflicts: snapshot.conflicts,
            reviewed_binding: nonce,
            expires_at: now.checked_add(TTL).ok_or_else(|| blocked(DRIFT))?,
        })
    }

    fn transaction(
        paths: &Paths,
        store: &AgyStore<'_>,
        phase: AgyTxPhase,
        payload: &AgyTransactionPayload,
    ) -> Result<(), CoreError> {
        agy::save_tx(&paths.data_dir, &store.crypto, PLATFORM, phase, payload)
    }
    fn new_payload(s: &Snapshot) -> AgyTransactionPayload {
        AgyTransactionPayload {
            was_running: false,
            target_credential_id: s.slot.credential_id.clone(),
            old_file_existed: true,
            original_token_b64: Some(STANDARD.encode(&s.raw[0])),
            original_jetski_b64: Some(STANDARD.encode(&s.raw[1])),
            original_cred_b64: None,
            original_app_storage_b64: None,
            app_storage_existed: false,
            app_storage_prev_username: None,
            app_storage_prev_gcp_tos: None,
            app_storage_written_username: None,
            app_storage_written_gcp_tos: None,
            settings_route: None,
            previous_active: s.vault.active.clone(),
            interrupted_pids: vec![],
        }
    }
    fn app_keys_match(
        paths: &Paths,
        payload: &AgyTransactionPayload,
        committed: Option<bool>,
    ) -> Result<(), CoreError> {
        if !payload.app_storage_existed {
            if app_bytes(paths)?.is_some() {
                return Err(blocked("AGY onboarding storage appeared during the repair; leave the pending journal and inspect it locally"));
            }
            return Ok(());
        }
        let app = agy::read_app_storage(paths)?
            .ok_or_else(|| blocked("AGY app storage changed during the repair"))?;
        for (key, before, written) in [
            (
                agy::APP_STORAGE_USERNAME,
                &payload.app_storage_prev_username,
                &payload.app_storage_written_username,
            ),
            (
                agy::APP_STORAGE_GCP_TOS,
                &payload.app_storage_prev_gcp_tos,
                &payload.app_storage_written_gcp_tos,
            ),
        ] {
            let current = SavedAppStorageValue::from_option(app.state.get(key).cloned());
            let matches = match committed {
                Some(true) => written.as_ref() == Some(&current),
                Some(false) => before.as_ref() == Some(&current),
                None => written.as_ref() == Some(&current) || before.as_ref() == Some(&current),
            };
            if !matches {
                return Err(blocked("An owned AGY onboarding setting changed unexpectedly; no recovery overwrite was attempted"));
            }
        }
        Ok(())
    }
    fn exact_sources(paths: &Paths, expected: [&[u8]; 2]) -> Result<(), CoreError> {
        let raw = sources(paths)?;
        if raw[0] != expected[0] || raw[1] != expected[1] {
            return Err(blocked(DRIFT));
        }
        Ok(())
    }
    fn known_sources(
        paths: &Paths,
        old: &[Vec<u8>; 2],
        target: &[u8],
    ) -> Result<[Vec<u8>; 2], CoreError> {
        let raw = sources(paths)?;
        if raw
            .iter()
            .enumerate()
            .any(|(i, b)| b != &old[i] && b != target)
        {
            return Err(blocked("A credential source contains an unknown newer value; preserve the pending repair journal"));
        }
        Ok(raw)
    }
    fn recheck_same_vault(paths: &Paths, raw: &[u8]) -> Result<(), CoreError> {
        if required_bytes(&vault_path(paths))? != raw {
            return Err(blocked(DRIFT));
        }
        Ok(())
    }
    fn guarded_restore(
        paths: &Paths,
        record: &AgyTransactionRecord,
        local: &Local<'_>,
        native: &crate::native_lock::NativeLockSet,
    ) -> Result<(), CoreError> {
        local.idle(paths)?;
        if record.platform != PLATFORM {
            return Err(blocked("Not a Windows file-only repair journal"));
        }
        let store = AgyStore::new(paths);
        let payload = record.payload(&store.crypto)?;
        if payload.was_running
            || !payload.interrupted_pids.is_empty()
            || payload.original_cred_b64.is_some()
            || payload.original_app_storage_b64.is_some()
            || !payload.old_file_existed
        {
            return Err(blocked("Invalid repair recovery journal"));
        }
        let decode = |v: &Option<String>| {
            v.as_ref()
                .and_then(|s| STANDARD.decode(s).ok())
                .ok_or_else(|| blocked("Missing exact original repair source"))
        };
        let old = [
            decode(&payload.original_token_b64)?,
            decode(&payload.original_jetski_b64)?,
        ];
        let vault_raw = required_bytes(&vault_path(paths))?;
        let mut vault = store.load()?;
        recheck_same_vault(paths, &vault_raw)?;
        let slot = journal_target(&vault, &payload.target_credential_id)?;
        let bytes = serde_json::to_vec(&slot.token_payload)
            .map_err(|_| blocked("Cannot read the exact saved repair grant"))?;
        let ledger = ReviewLedger::load(&store)?;
        if ledger.active.is_some()
            || ledger.recovery_digest.as_ref()
                != Some(&recovery_digest(
                    paths,
                    &payload.target_credential_id,
                    &old,
                    &bytes,
                )?)
        {
            return Err(blocked(
                "The exact consumed repair recovery proof is missing or changed",
            ));
        }
        let committed = ActiveAgyRecord::new(&slot, &slot.token_payload, &bytes);
        if matches!(record.phase, AgyTxPhase::Stopping) {
            exact_sources(paths, [&old[0], &old[1]])?;
            if vault.active != payload.previous_active {
                return Err(blocked("The active grant changed during a pending repair"));
            }
            app_keys_match(paths, &payload, Some(false))?;
            local.idle(paths)?;
            exact_sources(paths, [&old[0], &old[1]])?;
            recheck_same_vault(paths, &vault_raw)?;
            return agy::remove_tx(&paths.data_dir);
        }
        if matches!(record.phase, AgyTxPhase::Starting) {
            exact_sources(paths, [&bytes, &bytes])?;
            if vault.active.as_ref() != Some(&committed) {
                return Err(blocked(
                    "The committed repair's saved active record changed",
                ));
            }
            verify_preserved(&vault, &old)?;
            app_keys_match(paths, &payload, Some(true))?;
            local.idle(paths)?;
            exact_sources(paths, [&bytes, &bytes])?;
            recheck_same_vault(paths, &vault_raw)?;
            return agy::remove_tx(&paths.data_dir);
        }
        if vault.active != payload.previous_active && vault.active.as_ref() != Some(&committed) {
            return Err(blocked("The active grant changed during recovery"));
        }
        known_sources(paths, &old, &bytes)?;
        app_keys_match(paths, &payload, None)?;
        // The consumed recovery digest binds the proven original native paths,
        // machine and principal, and Writing is the only rollback phase.
        // Do not adopt an unfenced historical journal before those checks.
        native.mark_pending()?;
        // All source grants are either still native or already archived. Never
        // replace a third value and never delete/write the keyring.
        for (i, path) in file_paths(paths).iter().enumerate() {
            local.idle(paths)?;
            let current = known_sources(paths, &old, &bytes)?;
            if current[i] != old[i] {
                atomic_write(path, &old[i])?;
            }
        }
        local.idle(paths)?;
        exact_sources(paths, [&old[0], &old[1]])?;
        app_keys_match(paths, &payload, None)?;
        agy::restore_app_storage(paths, &payload)?;
        app_keys_match(paths, &payload, Some(false))?;
        local.idle(paths)?;
        recheck_same_vault(paths, &vault_raw)?;
        if vault.active != payload.previous_active {
            vault.active.clone_from(&payload.previous_active);
            store.save(&vault)?;
        }
        local.idle(paths)?;
        exact_sources(paths, [&old[0], &old[1]])?;
        app_keys_match(paths, &payload, Some(false))?;
        if store.load()?.active != vault.active {
            return Err(blocked("The restored active record could not be confirmed"));
        }
        agy::remove_tx(&paths.data_dir)
    }
    fn recovery_required(paths: &Paths) -> CoreError {
        let _ = agy::mark_tx_recovery_required(&paths.data_dir);
        CoreError::RecoveryRequired("AGY conflict repair is incomplete or its state changed. Keep all sources; close AGY and use the dedicated pending-transaction recovery before retrying".into())
    }
    // Keep an actionable, fixed reason on recovery failure, without exposing
    // the original native file contents, paths, process image, or parser text.
    fn recovery_required_because(paths: &Paths, error: CoreError) -> CoreError {
        let _ = agy::mark_tx_recovery_required(&paths.data_dir);
        let reason = match &error {
            CoreError::Io(_) => "file_or_permission_unavailable",
            CoreError::PreflightBlocked { message, .. } if message == STOP => {
                "agy_processes_running"
            }
            CoreError::PreflightBlocked { message, .. }
                if message.contains("matching process and user file-only") =>
            {
                "storage_mode_mismatch"
            }
            CoreError::PreflightBlocked { message, .. }
                if message.contains("relevant same-user AGY process") =>
            {
                "agy_process_status_unknown"
            }
            CoreError::PreflightBlocked { message, .. }
                if message.contains("Previous AGY credential layout") =>
            {
                "old_layout_also_present"
            }
            CoreError::PreflightBlocked { message, .. }
                if message.contains("unknown newer value")
                    || message.contains("onboarding setting changed")
                    || message.contains("onboarding storage appeared")
                    || message == DRIFT
                    || message.contains("active grant changed")
                    || message.contains("recovery proof is missing or changed") =>
            {
                "source_or_saved_state_changed"
            }
            CoreError::PreflightBlocked { message, .. }
                if message.contains("required AGY credential source is missing") =>
            {
                "required_source_missing"
            }
            CoreError::CredentialInvalid(_) | CoreError::InvalidConfig(_) => {
                "credential_or_journal_unreadable"
            }
            _ => "unconfirmed_recovery_state",
        };
        CoreError::RecoveryRequired(format!(
            "AGY pending repair recovery blocked: {reason}. Preserve the pending journal and existing sources; no automatic retry"
        ))
    }
    fn reviewed_app(
        paths: &Paths,
        snapshot: &Snapshot,
    ) -> Result<Option<agy::AppStorageUpdate>, CoreError> {
        if app_bytes(paths)? != snapshot.app {
            return Err(blocked(DRIFT));
        }
        let update = agy::prepare_app_storage(paths, &snapshot.slot.token_payload)?;
        if app_bytes(paths)? != snapshot.app {
            return Err(blocked(DRIFT));
        }
        match (&snapshot.app, &update) {
            (None, None) => {}
            (Some(raw), Some(update)) => {
                let mut expected: serde_json::Value =
                    serde_json::from_slice(raw).map_err(|_| blocked(DRIFT))?;
                let map = expected.as_object_mut().ok_or_else(|| blocked(DRIFT))?;
                if map.get(agy::APP_STORAGE_USERNAME) != update.previous_username.as_ref()
                    || map.get(agy::APP_STORAGE_GCP_TOS) != update.previous_gcp_tos.as_ref()
                {
                    return Err(blocked(DRIFT));
                }
                map.insert(
                    agy::APP_STORAGE_USERNAME.into(),
                    serde_json::Value::String(snapshot.slot.token_payload.id_token_email.clone()),
                );
                map.insert(
                    agy::APP_STORAGE_GCP_TOS.into(),
                    serde_json::Value::String(
                        if snapshot.slot.token_payload.is_business() {
                            "true"
                        } else {
                            "false"
                        }
                        .into(),
                    ),
                );
                let actual: serde_json::Value =
                    serde_json::from_slice(&update.bytes).map_err(|_| blocked(DRIFT))?;
                if actual != expected {
                    return Err(blocked(DRIFT));
                }
            }
            _ => return Err(blocked(DRIFT)),
        }
        Ok(update)
    }
    pub(in crate::agy) fn recover_pending_locked(
        paths: &Paths,
        record: &AgyTransactionRecord,
        _cred: &dyn WindowsCredStore,
        control: &dyn WindowsProcessControl,
        configured: ConfiguredFileMode,
        native: &crate::native_lock::NativeLockSet,
    ) -> Result<(), CoreError> {
        #[cfg(all(windows, not(test)))]
        let mode = StorageMode::current();
        #[cfg(any(not(windows), test))]
        let mode = StorageMode::FileOnly;
        if configured.matches(mode) != Some(true) {
            return Err(recovery_required_because(
                paths,
                blocked(
                    "AGY repair requires matching process and user file-only storage configuration",
                ),
            ));
        }
        #[cfg(all(windows, not(test)))]
        let config = windows::configured_file_mode;
        #[cfg(any(not(windows), test))]
        let config = || configured;
        guarded_restore(
            paths,
            record,
            &Local {
                processes: control,
                mode,
                configured: &config,
            },
            native,
        )
        .map_err(|error| recovery_required_because(paths, error))
    }
    pub(super) fn apply(
        paths: &Paths,
        binding: &str,
        _cred: &dyn WindowsCredStore,
        processes: &dyn WindowsProcessControl,
        mode: StorageMode,
        configured: impl Fn() -> ConfiguredFileMode,
    ) -> Result<AgyRepairResult, CoreError> {
        if !valid_hex(binding) {
            return Err(blocked(DRIFT));
        }
        let local = Local {
            processes,
            mode,
            configured: &configured,
        };
        let store = AgyStore::new(paths);
        let _lock = store.lock_clear()?;
        let native = slots::native_lease(paths, slots::SharedNativeScope::Windows, true)?;
        native.require_clear()?;
        let mut ledger = ReviewLedger::load(&store)?;
        let now = clock()?;
        let r = ledger.current(binding, now).ok_or_else(|| blocked(DRIFT))?;
        let id = r.target_id.clone();
        let digest = r.digest.clone();
        let snapshot = inspect(paths, &id, &local)?;
        if snapshot.digest != digest {
            return Err(blocked(DRIFT));
        }
        let mut archived = snapshot.vault.clone();
        let count = archive(
            &mut archived,
            &[
                slots::parse_cli_token(&snapshot.raw[0])?,
                slots::parse_cli_token(&snapshot.raw[1])?,
            ],
            &snapshot.slot,
        )?;
        let bytes = serde_json::to_vec(&snapshot.slot.token_payload)
            .map_err(|_| blocked("Cannot serialize the selected saved AGY grant"))?;
        let mut payload = new_payload(&snapshot);
        let app = reviewed_app(paths, &snapshot)?;
        if let Some(update) = &app {
            update.record(&mut payload);
        }
        let consumed_at = clock()?;
        if ledger.current(binding, consumed_at).is_none() {
            return Err(blocked(DRIFT));
        }
        ledger.recovery_digest = Some(recovery_digest(paths, &id, &snapshot.raw, &bytes)?);
        ledger.active = None;
        ledger.high_water = consumed_at;
        ledger.save(&store)?;
        // Consume first; then verify exactly the reviewed native/vault/app state
        // again before creating a journal or touching any credential.
        if inspect(paths, &id, &local)?.digest != digest {
            return Err(blocked(DRIFT));
        }
        native.mark_pending()?;
        if let Err(error) = transaction(paths, &store, AgyTxPhase::Stopping, &payload) {
            if agy::has_pending_tx(&paths.data_dir).unwrap_or(true) {
                return Err(recovery_required(paths));
            }
            slots::clear_native_pending(paths, &native)?;
            return Err(error);
        }
        let write_result = (|| -> Result<(), CoreError> {
            local.idle(paths)?;
            exact_sources(paths, [&snapshot.raw[0], &snapshot.raw[1]])?;
            recheck_same_vault(paths, &snapshot.vault_raw)?;
            if app_bytes(paths)? != snapshot.app {
                return Err(blocked(DRIFT));
            }
            transaction(paths, &store, AgyTxPhase::Writing, &payload)?;
            // Durable archives precede both native writes; rollback only changes
            // active bookkeeping, not any newly archived independent grant.
            store.save(&archived)?;
            let archived_raw = required_bytes(&vault_path(paths))?;
            let archived_readback = store.load()?;
            if encode_json(&archived_readback)? != encode_json(&archived)? {
                return Err(blocked(DRIFT));
            }
            verify_preserved(&archived_readback, &snapshot.raw)?;
            recheck_same_vault(paths, &archived_raw)?;
            local.idle(paths)?;
            exact_sources(paths, [&snapshot.raw[0], &snapshot.raw[1]])?;
            let [cli, desktop] = file_paths(paths);
            atomic_write(&desktop, &bytes)?;
            local.idle(paths)?;
            exact_sources(paths, [&snapshot.raw[0], &bytes])?;
            atomic_write(&cli, &bytes)?;
            local.idle(paths)?;
            exact_sources(paths, [&bytes, &bytes])?;
            if app_bytes(paths)? != snapshot.app {
                return Err(blocked(DRIFT));
            }
            if let Some(update) = &app {
                update.write()?;
                if app_bytes(paths)?.as_ref() != Some(&update.bytes) {
                    return Err(blocked(DRIFT));
                }
            }
            app_keys_match(paths, &payload, Some(true))?;
            local.idle(paths)?;
            recheck_same_vault(paths, &archived_raw)?;
            archived.active = Some(ActiveAgyRecord::new(
                &snapshot.slot,
                &snapshot.slot.token_payload,
                &bytes,
            ));
            store.save(&archived)?;
            local.idle(paths)?;
            exact_sources(paths, [&bytes, &bytes])?;
            app_keys_match(paths, &payload, Some(true))?;
            let final_vault = store.load()?;
            verify_preserved(&final_vault, &snapshot.raw)?;
            if encode_json(&final_vault)? != encode_json(&archived)?
                || journal_target(&final_vault, &id)?.token_payload != snapshot.slot.token_payload
            {
                return Err(blocked("AGY repair active record could not be confirmed"));
            }
            Ok(())
        })();
        if let Err(error) = write_result {
            let record = agy::read_tx(&paths.data_dir)
                .ok()
                .flatten()
                .ok_or_else(|| recovery_required(paths))?;
            if let Err(restore_error) = guarded_restore(paths, &record, &local, &native) {
                return Err(recovery_required_because(paths, restore_error));
            }
            slots::clear_native_pending(paths, &native)?;
            return Err(error);
        }
        // Starting is our committed, cleanup-only phase. If its write or the
        // deletion is uncertain, don't auto-roll back a potentially committed
        // repair. The dedicated recovery interprets the durable phase.
        transaction(paths, &store, AgyTxPhase::Starting, &payload)
            .map_err(|_| recovery_required(paths))?;
        agy::remove_tx(&paths.data_dir).map_err(|_| recovery_required(paths))?;
        slots::clear_native_pending(paths, &native)?;
        Ok(AgyRepairResult {
            target: snapshot.target,
            archived_sources: count,
            restored: true,
        })
    }

    #[cfg(test)]
    mod tests {
        include!("windows_repair/tests.rs");
    }
}
