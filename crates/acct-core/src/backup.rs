//! Portable credential backups. Version 1 authenticates the fixed header,
//! including a fresh salt and nonce. Recovery never replaces a live login.
use std::{
    collections::BTreeSet,
    fs,
    io::{self, IsTerminal, Read},
    num::NonZeroU32,
    path::PathBuf,
};

use acct_protocol::{
    AccountProvider, AccountScope, BackupData, BackupFile, BackupListData,
    CodexBackupItemDecision as Decision, CodexBackupItemDetail, CodexBackupItemReason as Reason,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, SecondsFormat, Utc};
use ring::{
    aead, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    agy::{
        require_tx_clear,
        slots::{self, AgyAccount, AgyCredentialSlot, AgyStore},
    },
    codex::{
        headless::{same_alias, validate_alias, Headless, RestoreSlotFailure, SlotGuard},
        identity::{parse_auth, same_refresh_grant},
    },
    journal::Journal,
    paths::Paths,
    vault::{
        atomic_write, decode_json, encode_json, read_bytes, reject_reparse_or_symlink,
        resolved_root, OperationLock, PlatformCrypto, VaultStore,
    },
    CoreError,
};

const MAGIC: &[u8; 8] = b"ACCTBAK\x01";
const HEADER_LEN: usize = 8 + 16 + 12;

#[derive(Serialize, Deserialize)]
struct Archive {
    created_at: String,
    payload: Payload,
}

#[derive(Serialize, Deserialize)]
enum Payload {
    Codex {
        desktop: Vec<Profile>,
        headless: Vec<Profile>,
    },
    Agy {
        accounts: Vec<AgyAccount>,
        credentials: Vec<AgyCredentialSlot>,
    },
}

#[derive(Serialize, Deserialize)]
struct Profile {
    alias: String,
    auth: String,
}

impl Profile {
    fn decode(&self) -> Result<(Zeroizing<Vec<u8>>, String), CoreError> {
        if self.alias.trim().is_empty()
            || self.alias.trim() != self.alias
            || self.alias.starts_with('-')
            || self.alias.chars().any(char::is_control)
        {
            return Err(invalid());
        }
        let raw = Zeroizing::new(STANDARD.decode(&self.auth).map_err(|_| invalid())?);
        let owner = parse_auth(&raw)?.owner();
        Ok((raw, owner))
    }
}

impl Archive {
    fn summary(&self, name: String) -> BackupData {
        let (provider, accounts) = match &self.payload {
            Payload::Codex { desktop, headless } => {
                (AccountProvider::Codex, desktop.len() + headless.len())
            }
            Payload::Agy { credentials, .. } => (AccountProvider::Agy, credentials.len()),
        };
        BackupData {
            name,
            provider,
            created_at: self.created_at.clone(),
            accounts,
            skipped: 0,
            restored: 0,
            details: Vec::new(),
            codex_details: Vec::new(),
        }
    }
}

fn invalid() -> CoreError {
    CoreError::CredentialInvalid("Cannot open backup. Check its integrity and passphrase".into())
}

pub fn passphrase_from_stdin() -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let input = io::stdin();
    if input.is_terminal() {
        return Err(CoreError::InvalidArgs(
            "Provide the backup passphrase through a private pipe".into(),
        ));
    }
    let mut passphrase = Zeroizing::new(Vec::with_capacity(1027));
    input.lock().take(1027).read_to_end(&mut passphrase)?;
    if passphrase.last() == Some(&b'\n') {
        passphrase.pop();
        if passphrase.last() == Some(&b'\r') {
            passphrase.pop();
        }
    }
    validate_passphrase(&passphrase)?;
    Ok(passphrase)
}

fn validate_passphrase(passphrase: &[u8]) -> Result<(), CoreError> {
    if !(12..=1024).contains(&passphrase.len())
        || std::str::from_utf8(passphrase).map_or(true, |s| {
            s.trim().is_empty() || s.chars().any(char::is_control)
        })
    {
        return Err(CoreError::InvalidArgs(
            "Use a single-line passphrase of 12 to 1024 UTF-8 bytes".into(),
        ));
    }
    Ok(())
}

fn key(passphrase: &[u8], header: &[u8]) -> Result<(aead::LessSafeKey, aead::Nonce), CoreError> {
    let mut derived = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(600_000).unwrap(),
        &header[8..24],
        passphrase,
        derived.as_mut(),
    );
    let key = aead::UnboundKey::new(&aead::AES_256_GCM, derived.as_ref()).map_err(|_| invalid())?;
    let nonce = aead::Nonce::try_assume_unique_for_key(&header[24..]).map_err(|_| invalid())?;
    Ok((aead::LessSafeKey::new(key), nonce))
}

fn seal(archive: &Archive, passphrase: &[u8]) -> Result<Vec<u8>, CoreError> {
    let mut header = [0; HEADER_LEN];
    header[..8].copy_from_slice(MAGIC);
    SystemRandom::new()
        .fill(&mut header[8..])
        .map_err(|_| CoreError::Internal("Backup randomness unavailable".into()))?;
    let (key, nonce) = key(passphrase, &header)?;
    let mut content = Zeroizing::new(encode_json(archive)?);
    key.seal_in_place_append_tag(nonce, aead::Aad::from(header), &mut *content)
        .map_err(|_| CoreError::Internal("Cannot encrypt backup".into()))?;
    Ok([header.as_slice(), content.as_slice()].concat())
}

fn open(bytes: &mut [u8], passphrase: &[u8]) -> Result<Archive, CoreError> {
    if !bytes.starts_with(MAGIC) || bytes.len() < HEADER_LEN + aead::AES_256_GCM.tag_len() {
        return Err(invalid());
    }
    let (header, content) = bytes.split_at_mut(HEADER_LEN);
    let (key, nonce) = key(passphrase, header)?;
    let plain = key
        .open_in_place(nonce, aead::Aad::from(&*header), content)
        .map_err(|_| invalid())?;
    decode_json(plain, "account backup").map_err(|_| invalid())
}

fn directory(paths: &Paths) -> Result<PathBuf, CoreError> {
    let root = resolved_root(&paths.data_dir)?.join("backups");
    reject_reparse_or_symlink(&root)?;
    Ok(root)
}

fn valid_name(name: &str) -> bool {
    name.strip_suffix(".acctbak").is_some_and(|base| {
        !base.is_empty()
            && base.len() <= 96
            && base.as_bytes()[0].is_ascii_alphanumeric()
            && base
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    })
}

pub fn list(paths: &Paths) -> Result<BackupListData, CoreError> {
    let root = directory(paths)?;
    let mut files = Vec::new();
    if root.try_exists()? {
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !valid_name(&name) || !entry.file_type()?.is_file() {
                continue;
            }
            reject_reparse_or_symlink(&entry.path())?;
            let meta = entry.metadata()?;
            files.push(BackupFile {
                name,
                bytes: meta.len(),
                modified_at: DateTime::<Utc>::from(meta.modified()?)
                    .to_rfc3339_opts(SecondsFormat::Secs, true),
            });
        }
    }
    files.sort_by(|a, b| {
        b.modified_at
            .cmp(&a.modified_at)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(BackupListData {
        directory: root.to_string_lossy().into_owned(),
        files,
    })
}

fn snapshot(paths: &Paths, provider: AccountProvider) -> Result<Archive, CoreError> {
    let _lock = OperationLock::acquire(&paths.data_dir)?;
    let crypto = PlatformCrypto::default();
    Journal::new(&paths.data_dir, &crypto).require_clear()?;
    let payload = match provider {
        AccountProvider::Codex => {
            let slots = Headless::from_paths(paths)?;
            let roster = slots.registered_slots()?;
            let aliases = roster
                .iter()
                .map(|(alias, _)| alias.as_str())
                .collect::<Vec<_>>();
            let _registry = slots.registry_slots_lock(&aliases)?;
            if slots.registered_slots()? != roster {
                return Err(CoreError::blocked(
                    "The isolated account list changed before backup; retry after reviewing it",
                ));
            }
            let vault = VaultStore::new(&paths.data_dir, &crypto).load()?;
            let mut desktop = Vec::new();
            let mut headless = Vec::new();
            for (owner, record) in vault.accounts {
                let profile = Profile {
                    alias: record.alias,
                    auth: record.auth,
                };
                if profile.decode()?.1 != owner {
                    return Err(invalid());
                }
                desktop.push(profile);
            }
            for (alias, home) in roster {
                if let Some(raw) = read_bytes(&home.join("auth.json"), true)? {
                    parse_auth(&raw)?;
                    headless.push(Profile {
                        alias,
                        auth: STANDARD.encode(raw),
                    });
                }
            }
            Payload::Codex { desktop, headless }
        }
        AccountProvider::Agy => {
            require_tx_clear(&paths.data_dir)?;
            let store = AgyStore::new(paths);
            let vault = store.load()?;
            // A rotated credential already saved in a slot is portable. A
            // pending rotation without its own saved slot needs reconciliation.
            if vault.pending_refresh.values().any(|token| {
                let hash = slots::refresh_hash(token);
                !vault
                    .credentials
                    .iter()
                    .any(|slot| slot.refresh_hash == hash)
            }) {
                return Err(CoreError::blocked(
                    "Verify the pending AGY credential before backing up",
                ));
            }
            for slot in &vault.credentials {
                let _idle = store.check_slot_idle(&slot.credential_id)?;
            }
            Payload::Agy {
                accounts: vault.accounts,
                credentials: vault.credentials,
            }
        }
    };
    Ok(Archive {
        created_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        payload,
    })
}

pub fn create(
    paths: &Paths,
    provider: AccountProvider,
    passphrase: &[u8],
) -> Result<BackupData, CoreError> {
    validate_passphrase(passphrase)?;
    let archive = snapshot(paths, provider)?;
    let mut result = archive.summary(String::new());
    if result.accounts == 0 {
        return Err(CoreError::blocked("No saved accounts to back up"));
    }
    let bytes = seal(&archive, passphrase)?;
    let provider = match provider {
        AccountProvider::Codex => "codex",
        AccountProvider::Agy => "agy",
    };
    let digest = format!("{:x}", Sha256::digest(&bytes));
    result.name = format!(
        "{provider}-{}-{}.acctbak",
        Utc::now().format("%Y%m%dT%H%M%SZ"),
        &digest[..20]
    );
    atomic_write(&directory(paths)?.join(&result.name), &bytes)?;
    Ok(result)
}

fn codex_item(
    index: usize,
    scope: AccountScope,
    profile: &Profile,
    decision: Decision,
    reason: Reason,
) -> CodexBackupItemDetail {
    let alias = profile.alias.as_str();
    // Aliases may be e-mail derived or contain arbitrary imported text. Do
    // not echo identifying addresses, controls or token-like strings.
    let label = if alias.len() <= 96
        && !alias.contains('@')
        && !alias.chars().any(char::is_control)
        && crate::redact::redact_text(alias, &[]) == alias
    {
        alias.to_owned()
    } else {
        "[hidden]".into()
    };
    CodexBackupItemDetail {
        index,
        alias: label,
        scope,
        decision,
        reason,
    }
}

fn restore_codex_with(
    paths: &Paths,
    desktop: Vec<Profile>,
    headless: Vec<Profile>,
    apply: bool,
    restore_slot: impl Fn(&Headless, &SlotGuard, &str, &[u8], Reason) -> Result<(), RestoreSlotFailure>,
) -> Result<Vec<CodexBackupItemDetail>, CoreError> {
    let crypto = PlatformCrypto::default();
    let store = VaultStore::new(&paths.data_dir, &crypto);
    let slots = Headless::from_paths(paths)?;
    let roster = slots.registered_slots()?;
    // Lock the complete observed registry and every valid archive destination
    // before the first read/write of a target grant. A changed roster after
    // locking is not silently admitted. The preview remains advisory/read-only.
    let registry = if apply {
        let mut aliases = roster
            .iter()
            .map(|(alias, _)| alias.as_str())
            .collect::<Vec<_>>();
        aliases.extend(
            headless
                .iter()
                .filter(|profile| validate_alias(&profile.alias).is_ok())
                .map(|profile| profile.alias.as_str()),
        );
        let guard = slots.restore_registry_lock(&aliases)?;
        if slots.registered_slots()? != roster {
            return Err(CoreError::blocked(
                "The isolated account list changed before restore; preview again",
            ));
        }
        Some(guard)
    } else {
        None
    };
    let mut vault = store.load()?;
    let live_raw =
        read_bytes(&paths.codex_desktop_home.join("auth.json"), true)?.map(Zeroizing::new);
    let live = live_raw
        .as_deref()
        .map(|raw| parse_auth(raw))
        .transpose()?
        .map(|id| id.owner());
    let mut existing_headless = Vec::new();
    let mut occupied = BTreeSet::new();
    for (_, home) in roster {
        if let Some(raw) = read_bytes(&home.join("auth.json"), true)? {
            occupied.insert(parse_auth(&raw)?.owner());
            existing_headless.push(Zeroizing::new(raw));
        }
    }
    let mut details = Vec::new();
    let mut desktop_indices = Vec::new();
    for profile in desktop {
        let index = details.len() + 1;
        let mut item = codex_item(
            index,
            AccountScope::Desktop,
            &profile,
            Decision::Conflict,
            Reason::InvalidCredential,
        );
        let Ok((raw, owner)) = profile.decode() else {
            details.push(item);
            continue;
        };
        if live.as_ref() == Some(&owner) || vault.accounts.contains_key(&owner) {
            item.decision = Decision::Skipped;
            item.reason = Reason::AlreadyPresent;
        } else if vault.accounts.iter().any(|(key, known)| {
            *key == profile.alias || known.alias == profile.alias || known.alias == owner
        }) {
            item.reason = Reason::AliasConflict;
        } else {
            let mut shared = false;
            for candidate in &existing_headless {
                shared |= same_refresh_grant(&raw, candidate)?;
            }
            for candidate in vault.accounts.values() {
                shared |= same_refresh_grant(&raw, &candidate.raw()?)?;
            }
            if let Some(candidate) = &live_raw {
                shared |= same_refresh_grant(&raw, candidate)?;
            }
            if shared {
                item.reason = Reason::SharedGrant;
            } else if vault.put_account(&raw, &profile.alias, false).is_ok() {
                item.decision = Decision::WouldRestore;
                item.reason = Reason::MissingSlot;
                desktop_indices.push(details.len());
            }
        }
        details.push(item);
    }
    // Plan every slot before writing the first. No ambiguous home is reused.
    let mut staged: Vec<(usize, String, Zeroizing<Vec<u8>>, Reason)> = Vec::new();
    for profile in headless {
        let index = details.len() + 1;
        let mut item = codex_item(
            index,
            AccountScope::Headless,
            &profile,
            Decision::Conflict,
            Reason::InvalidCredential,
        );
        let Ok((raw, owner)) = profile.decode() else {
            details.push(item);
            continue;
        };
        let target = slots.backup_restore_reason(&profile.alias, &raw);
        item.reason = target;
        if target == Reason::AlreadyPresent {
            item.decision = Decision::Skipped;
        } else if matches!(target, Reason::MissingSlot | Reason::RemovedSlotVerified) {
            if staged
                .iter()
                .any(|(_, alias, _, _)| same_alias(alias, &profile.alias))
            {
                item.reason = Reason::AliasConflict;
            } else if occupied.contains(&owner) {
                item.reason = Reason::DuplicateIdentity;
            } else {
                let mut shared = false;
                for candidate in &existing_headless {
                    shared |= same_refresh_grant(&raw, candidate)?;
                }
                for (_, _, candidate, _) in &staged {
                    shared |= same_refresh_grant(&raw, candidate)?;
                }
                for candidate in vault.accounts.values() {
                    shared |= same_refresh_grant(&raw, &candidate.raw()?)?;
                }
                if let Some(candidate) = &live_raw {
                    shared |= same_refresh_grant(&raw, candidate)?;
                }
                if shared {
                    item.reason = Reason::SharedGrant;
                } else {
                    occupied.insert(owner);
                    item.decision = Decision::WouldRestore;
                    staged.push((details.len(), profile.alias, raw, target));
                }
            }
        }
        details.push(item);
    }
    // Preserve the former all-or-nothing admission rule for ambiguous
    // refresh ownership. An archive with a shared refresh grant must not
    // choose a winner by iteration order, even if other entries are valid.
    if details
        .iter()
        .any(|item| item.reason == Reason::SharedGrant)
    {
        for item in &mut details {
            if item.decision == Decision::WouldRestore {
                item.decision = Decision::Conflict;
                item.reason = Reason::ArchiveGrantConflict;
            }
        }
        return Ok(details);
    }
    let Some(guard) = registry.as_ref() else {
        return Ok(details);
    };
    // The vault publish is one durable transaction. If the writer fails, do
    // not claim either success or nonexecution until the user rechecks.
    let mut stopped = None;
    if !desktop_indices.is_empty() {
        let saved = store.save(&vault).is_ok();
        for i in desktop_indices {
            details[i].decision = if saved {
                Decision::Restored
            } else {
                Decision::Unknown
            };
            if !saved {
                details[i].reason = Reason::WriteUnconfirmed;
            }
        }
        if !saved {
            stopped = Some(Reason::EarlierWriteUnconfirmed);
        }
    }
    for (i, alias, raw, reason) in staged {
        let item = &mut details[i];
        if let Some(reason) = stopped {
            item.decision = Decision::Unexecuted;
            item.reason = reason;
            continue;
        }
        match restore_slot(&slots, guard, &alias, &raw, reason) {
            Ok(()) => item.decision = Decision::Restored,
            Err(RestoreSlotFailure::BeforeWrite(reason)) => {
                item.decision = Decision::Unexecuted;
                item.reason = reason;
                stopped = Some(Reason::EarlierTargetBlocked);
            }
            Err(RestoreSlotFailure::Unconfirmed) => {
                item.decision = Decision::Unknown;
                item.reason = Reason::WriteUnconfirmed;
                stopped = Some(Reason::EarlierWriteUnconfirmed);
            }
        }
    }
    Ok(details)
}

pub fn inspect(
    paths: &Paths,
    name: &str,
    passphrase: &[u8],
    apply: bool,
) -> Result<BackupData, CoreError> {
    inspect_with_restore(
        paths,
        name,
        passphrase,
        apply,
        |slots, guard, alias, raw, reason| slots.restore_missing(guard, alias, raw, reason),
    )
}
fn inspect_with_restore(
    paths: &Paths,
    name: &str,
    passphrase: &[u8],
    apply: bool,
    restore_slot: impl Fn(&Headless, &SlotGuard, &str, &[u8], Reason) -> Result<(), RestoreSlotFailure>,
) -> Result<BackupData, CoreError> {
    validate_passphrase(passphrase)?;
    if !valid_name(name) {
        return Err(CoreError::InvalidArgs(
            "Select a backup file from the backup directory".into(),
        ));
    }
    let path = directory(paths)?.join(name);
    let mut bytes = Zeroizing::new(read_bytes(&path, false)?.expect("required file"));
    let archive = open(&mut bytes, passphrase)?;
    let mut result = archive.summary(name.into());
    // Never trust a backup filename as its provider. Select the gate only
    // after authentication, and retain it through the restore's durable
    // mutation. Preview stays read-only. Maintenance precedes OperationLock.
    let _managed = if apply {
        use acct_protocol::maintenance_cli::CliTool;
        Some(crate::maintenance_cli::managed_run_guard(
            paths,
            match &archive.payload {
                Payload::Codex { .. } => CliTool::Codex,
                Payload::Agy { .. } => CliTool::Agy,
            },
        )?)
    } else {
        None
    };
    let _guard = if apply {
        Some(OperationLock::acquire(&paths.data_dir)?)
    } else {
        OperationLock::acquire_existing_shared(&paths.data_dir)?
    };
    Journal::new(&paths.data_dir, &PlatformCrypto::default()).require_clear()?;
    let available = match archive.payload {
        Payload::Codex { desktop, headless } => {
            let details = restore_codex_with(paths, desktop, headless, apply, restore_slot)?;
            let added = details
                .iter()
                .filter(|item| matches!(item.decision, Decision::WouldRestore | Decision::Restored))
                .count();
            result.codex_details = details;
            added
        }
        Payload::Agy {
            accounts,
            credentials,
        } => {
            require_tx_clear(&paths.data_dir)?;
            let store = AgyStore::new(paths);
            let mut vault = store.load()?;
            let details = slots::backup_restore::restore_missing_detailed(
                &mut vault,
                accounts,
                credentials,
                apply,
            )?;
            let added = details
                .iter()
                .filter(|item| {
                    matches!(
                        item.decision,
                        acct_protocol::BackupItemDecision::WouldRestore
                            | acct_protocol::BackupItemDecision::Restored
                    )
                })
                .count();
            if apply && added > 0 {
                store.save(&vault)?;
            }
            result.details = details;
            added
        }
    };
    result.skipped = result.accounts - available;
    if apply {
        result.restored = available;
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODEX_PASS: &[u8] = b"synthetic backup passphrase";
    fn codex_paths() -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        fs::create_dir(dir.path().join("home")).unwrap();
        let paths = Paths::from_dirs(dir.path().join("home"), dir.path().join("data"), None, None);
        (dir, paths)
    }
    fn fixture_slot(
        paths: &Paths,
        alias: &str,
        subject: &str,
        generation: u8,
    ) -> (PathBuf, Vec<u8>) {
        let slots = Headless::from_paths(paths).unwrap();
        let home = slots.init_headless_dir(alias).unwrap();
        let raw = crate::codex::tests::auth(subject, generation);
        atomic_write(&home.join("auth.json"), &raw).unwrap();
        slots.save(alias).unwrap();
        (home, raw)
    }
    fn copy_archive(source: &Paths, target: &Paths, name: &str) {
        let dir = directory(target).unwrap();
        fs::create_dir_all(&dir).unwrap();
        fs::copy(source.data_dir.join("backups").join(name), dir.join(name)).unwrap();
    }
    fn synthetic_apply(paths: &Paths, name: &str) -> BackupData {
        inspect_with_restore(
            paths,
            name,
            CODEX_PASS,
            true,
            |slots, guard, alias, raw, reason| {
                slots.restore_missing_with(guard, alias, raw, reason, || Ok(()))
            },
        )
        .unwrap()
    }
    #[test]
    fn shared_physical_slot_lock_blocks_backup_and_entire_restore_before_credentials_write() {
        let (_s, source) = codex_paths();
        let (_t, target) = codex_paths();
        let (source_home, source_raw) = fixture_slot(&source, "a", "synthetic-a", 1);
        fixture_slot(&source, "b", "synthetic-b", 1);

        let mut source_other = source.clone();
        source_other.data_dir = source.data_dir.with_file_name("other-data");
        let other_source = Headless::from_paths(&source_other).unwrap();
        let held = other_source.slot_lock("a").unwrap();
        assert!(create(&source, AccountProvider::Codex, CODEX_PASS).is_err());
        assert_eq!(fs::read(source_home.join("auth.json")).unwrap(), source_raw);
        drop(held);

        let archive = create(&source, AccountProvider::Codex, CODEX_PASS).unwrap();
        copy_archive(&source, &target, &archive.name);
        let mut target_other = target.clone();
        target_other.data_dir = target.data_dir.with_file_name("other-data");
        let other_target = Headless::from_paths(&target_other).unwrap();
        // Contention on even the second, not-yet-created destination must
        // block the whole apply before it can publish the first credential.
        let held = other_target.slot_lock("b").unwrap();
        assert!(inspect_with_restore(
            &target,
            &archive.name,
            CODEX_PASS,
            true,
            |_, _, _, _, _| panic!("busy native target must not begin restore"),
        )
        .is_err());
        assert!(!target.codex_accounts_root.join("a/auth.json").exists());
        assert!(!target.codex_accounts_root.join("b/auth.json").exists());
        drop(held);

        // The actual desktop home is independently shared across data dirs,
        // even if the other writer isn't changing the isolated registry.
        let shared = target.codex_desktop_home.clone();
        fs::create_dir_all(&shared).unwrap();
        let original = crate::codex::tests::auth("synthetic-existing-desktop", 1);
        fs::write(shared.join("auth.json"), &original).unwrap();
        let resource = crate::native_lock::NativeResource::directory(&shared).unwrap();
        let fixture = target.codex_accounts_root.parent().unwrap();
        let active = crate::native_lock::NativeLockSet::acquire(
            &target_other.data_dir,
            fixture,
            std::slice::from_ref(&resource),
        )
        .unwrap();
        let assert_blocked = || {
            assert!(inspect_with_restore(
                &target,
                &archive.name,
                CODEX_PASS,
                true,
                |_, _, _, _, _| panic!("busy/pending shared home must not begin restore"),
            )
            .is_err());
            assert!(!target.codex_accounts_root.join("a/auth.json").exists());
            assert!(!target.codex_accounts_root.join("b/auth.json").exists());
            assert!(
                !VaultStore::new(&target.data_dir, &PlatformCrypto::default())
                    .path
                    .exists()
            );
            assert_eq!(fs::read(shared.join("auth.json")).unwrap(), original);
        };
        assert_blocked();
        active.mark_pending().unwrap();
        drop(active);
        assert_blocked();
        let recovery = crate::native_lock::NativeLockSet::acquire(
            &target_other.data_dir,
            fixture,
            &[resource],
        )
        .unwrap();
        recovery.clear_pending().unwrap();
        drop(recovery);
        assert_eq!(synthetic_apply(&target, &archive.name).restored, 2);
        assert_eq!(fs::read(shared.join("auth.json")).unwrap(), original);
    }

    #[test]
    fn codex_backup_remove_restore_preserves_original_home_sessions_and_configuration() {
        let (_temp, paths) = codex_paths();
        let (home, raw) = fixture_slot(&paths, "fixture-a", "fixture-subject-a", 1);
        let slots = Headless::from_paths(&paths).unwrap();
        let config = fs::read(home.join("config.toml")).unwrap();
        fs::create_dir(home.join("sessions")).unwrap();
        fs::write(
            home.join("sessions/synthetic-session.jsonl"),
            b"synthetic-session-data",
        )
        .unwrap();
        let archive = create(&paths, AccountProvider::Codex, CODEX_PASS).unwrap();
        slots.remove("fixture-a").unwrap();
        assert!(!home.join("auth.json").exists());
        let before = inspect(&paths, &archive.name, CODEX_PASS, false).unwrap();
        assert!(before.codex_report_valid(true));
        assert_eq!(before.codex_details[0].reason, Reason::RemovedSlotVerified);
        assert!(!home.join("auth.json").exists());
        let actual = synthetic_apply(&paths, &archive.name);
        assert!(actual.codex_report_valid(false));
        assert_eq!(actual.restored, 1);
        assert_eq!(actual.codex_details[0].decision, Decision::Restored);
        assert_eq!(fs::read(home.join("auth.json")).unwrap(), raw);
        assert_eq!(fs::read(home.join("config.toml")).unwrap(), config);
        assert_eq!(
            fs::read(home.join("sessions/synthetic-session.jsonl")).unwrap(),
            b"synthetic-session-data"
        );
        let repeat = inspect(&paths, &archive.name, CODEX_PASS, false).unwrap();
        assert_eq!(repeat.codex_details[0].decision, Decision::Skipped);
        assert_eq!(repeat.codex_details[0].reason, Reason::AlreadyPresent);
    }
    #[test]
    fn codex_backup_conflicts_on_unproved_or_changed_removed_homes_and_old_grants() {
        let (_s, source) = codex_paths();
        let (_t, target) = codex_paths();
        let (source_home, _) = fixture_slot(&source, "a", "subject-a", 1);
        let archive = create(&source, AccountProvider::Codex, CODEX_PASS).unwrap();
        copy_archive(&source, &target, &archive.name);
        let slots = Headless::from_paths(&target).unwrap();
        let target_home = slots.init_headless_dir("a").unwrap();
        fs::write(target_home.join("synthetic-session"), b"unrelated-session").unwrap();
        let checked = inspect(&target, &archive.name, CODEX_PASS, false).unwrap();
        assert_eq!(checked.codex_details[0].reason, Reason::DirectoryUnverified);
        assert_eq!(synthetic_apply(&target, &archive.name).restored, 0);
        assert_eq!(
            fs::read(target_home.join("synthetic-session")).unwrap(),
            b"unrelated-session"
        );
        assert!(!target_home.join("auth.json").exists());
        let original = Headless::from_paths(&source).unwrap();
        original.remove("a").unwrap();
        fs::write(source_home.join("new-session"), b"synthetic-new-session").unwrap();
        assert_eq!(
            inspect(&source, &archive.name, CODEX_PASS, false)
                .unwrap()
                .codex_details[0]
                .reason,
            Reason::DirectoryUnverified
        );
        let (_rot, rot) = codex_paths();
        let (rot_home, _) = fixture_slot(&rot, "a", "subject-a", 1);
        let archive = create(&rot, AccountProvider::Codex, CODEX_PASS).unwrap();
        let new_auth = crate::codex::tests::auth("subject-a", 2);
        atomic_write(&rot_home.join("auth.json"), &new_auth).unwrap();
        let rot_slots = Headless::from_paths(&rot).unwrap();
        rot_slots.save("a").unwrap();
        rot_slots.remove("a").unwrap();
        assert_eq!(
            inspect(&rot, &archive.name, CODEX_PASS, false)
                .unwrap()
                .codex_details[0]
                .reason,
            Reason::RemovedGrantChanged
        );
    }
    #[test]
    fn codex_backup_partial_restore_stops_and_recheck_never_replays_completed_slots() {
        let (_s, source) = codex_paths();
        let (_t, target) = codex_paths();
        for a in ["a", "b", "c"] {
            fixture_slot(&source, a, &format!("fixture-subject-{a}"), 1);
        }
        let archive = create(&source, AccountProvider::Codex, CODEX_PASS).unwrap();
        copy_archive(&source, &target, &archive.name);
        let plan = inspect(&target, &archive.name, CODEX_PASS, false).unwrap();
        assert!(plan.codex_report_valid(true));
        assert_eq!(plan.accounts, 3);
        // An unmanaged writer can still create the second destination after
        // managed locks are acquired. The actual restore must fail before its
        // target write and stop further rows; preserve the external directory.
        let partial = inspect_with_restore(
            &target,
            &archive.name,
            CODEX_PASS,
            true,
            |slots, guard, alias, raw, reason| {
                if alias == "b" {
                    fs::create_dir(slots.home(alias).unwrap()).unwrap();
                }
                slots.restore_missing_with(guard, alias, raw, reason, || Ok(()))
            },
        )
        .unwrap();
        assert!(partial.codex_report_valid(false) && partial.codex_restore_partial());
        assert_eq!(partial.restored, 1);
        assert_eq!(
            partial
                .codex_details
                .iter()
                .map(|d| d.decision)
                .collect::<Vec<_>>(),
            [
                Decision::Restored,
                Decision::Unexecuted,
                Decision::Unexecuted
            ]
        );
        assert_eq!(partial.codex_details[1].reason, Reason::TargetChanged);
        let external = Headless::from_paths(&target).unwrap().home("b").unwrap();
        assert_eq!(fs::read_dir(&external).unwrap().count(), 0);
        fs::remove_dir(external).unwrap();
        let observed = inspect(&target, &archive.name, CODEX_PASS, false).unwrap();
        assert_eq!(observed.codex_details[0].decision, Decision::Skipped);
        let slots = Headless::from_paths(&target).unwrap();
        let a_path = slots.home("a").unwrap().join("auth.json");
        let a_before = fs::read(&a_path).unwrap();
        let uncertain = inspect_with_restore(
            &target,
            &archive.name,
            CODEX_PASS,
            true,
            |slots, guard, alias, raw, reason| {
                slots.restore_missing_with(guard, alias, raw, reason, || Ok(()))?;
                // Fault injection after real publishing: a lost final receipt is
                // indistinguishable from an I/O error after commit to callers.
                if alias == "b" {
                    Err(RestoreSlotFailure::Unconfirmed)
                } else {
                    Ok(())
                }
            },
        )
        .unwrap();
        assert!(uncertain.codex_report_valid(false) && uncertain.codex_restore_partial());
        assert_eq!(uncertain.codex_details[1].decision, Decision::Unknown);
        assert_eq!(uncertain.codex_details[2].decision, Decision::Unexecuted);
        let final_plan = inspect(&target, &archive.name, CODEX_PASS, false).unwrap();
        assert_eq!(final_plan.codex_details[1].decision, Decision::Skipped);
        let final_result = synthetic_apply(&target, &archive.name);
        assert_eq!(final_result.restored, 1);
        assert!(!final_result.codex_restore_partial());
        assert_eq!(fs::read(a_path).unwrap(), a_before);
    }

    #[test]
    fn encrypted_full_agy_backup_restores_distinct_billing_and_region_slots_on_existing_consumer() {
        use crate::agy::slots::{
            new_credential_id, parse_cli_token, refresh_hash, AccountStatus, ActiveAgyRecord,
            AgyVault, CredentialHealth, CredentialSource,
        };
        use acct_protocol::{BackupItemDecision, BackupItemReason};
        let src_dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let dst_dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let source = Paths::from_dirs(
            src_dir.path().join("home"),
            src_dir.path().join("data"),
            None,
            None,
        );
        let target = Paths::from_dirs(
            dst_dir.path().join("home"),
            dst_dir.path().join("data"),
            None,
            None,
        );
        let owner = AgyAccount {
            sub: "synthetic-google-sub".into(),
            email: "synthetic@example.invalid".into(),
            alias: "971021".into(),
            disabled: false,
            status: AccountStatus::Ok,
            updated_at: 42,
        };
        let make = |alias: Option<&str>,
                    method: &str,
                    project: Option<&str>,
                    location: Option<&str>,
                    grant: &str| {
            let payload=parse_cli_token(&serde_json::to_vec(&serde_json::json!({"id_token_email":owner.email,"token":{"refresh_token":grant,"access_token":"synthetic-access"},"auth_method":method,"project_id":project,"location":location})).unwrap()).unwrap();
            AgyCredentialSlot {
                credential_id: new_credential_id(),
                account_sub: owner.sub.clone(),
                selector: alias.map(str::to_owned),
                label: "synthetic fixture".into(),
                source: CredentialSource::NativeAgyLogin,
                refresh_hash: refresh_hash(&payload),
                token_payload: payload,
                health: CredentialHealth::Valid,
                last_verified_at: 42,
                updated_at: 42,
            }
        };
        let consumer = make(None, "consumer", None, None, "synthetic-consumer-grant");
        let global = make(
            Some("971021-gcp"),
            "gcp",
            Some("synthetic-project"),
            Some("global"),
            "synthetic-global-grant",
        );
        let eu = make(
            Some("971021-gcp-eu"),
            "gcp",
            Some("synthetic-project"),
            Some("eu"),
            "synthetic-eu-grant",
        );
        let active = ActiveAgyRecord::new(
            &consumer,
            &consumer.token_payload,
            b"synthetic current state",
        );
        AgyStore::new(&source)
            .save(&AgyVault {
                accounts: vec![owner.clone()],
                credentials: vec![consumer.clone(), global.clone(), eu.clone()],
                ..AgyVault::default()
            })
            .unwrap();
        let target_store = AgyStore::new(&target);
        target_store
            .save(&AgyVault {
                accounts: vec![owner],
                credentials: vec![consumer.clone()],
                active: Some(active.clone()),
                ..AgyVault::default()
            })
            .unwrap();
        let pass = b"synthetic backup fixture passphrase";
        let encrypted = create(&source, AccountProvider::Agy, pass).unwrap();
        let dir = target.data_dir.join("backups");
        fs::create_dir_all(&dir).unwrap();
        fs::copy(
            source.data_dir.join("backups").join(&encrypted.name),
            dir.join(&encrypted.name),
        )
        .unwrap();
        let bytes_before = fs::read(target.data_dir.join(if cfg!(windows) {
            "agy-vault.dpapi"
        } else {
            "agy-vault.json"
        }))
        .unwrap();
        let preview = inspect(&target, &encrypted.name, pass, false).unwrap();
        assert_eq!(
            (preview.accounts, preview.skipped, preview.restored),
            (3, 1, 0)
        );
        assert_eq!(
            preview
                .details
                .iter()
                .map(|d| d.decision)
                .collect::<Vec<_>>(),
            vec![
                BackupItemDecision::Skipped,
                BackupItemDecision::WouldRestore,
                BackupItemDecision::WouldRestore
            ]
        );
        assert_eq!(preview.details[0].reason, BackupItemReason::DuplicateGrant);
        assert_eq!(
            bytes_before,
            fs::read(target.data_dir.join(if cfg!(windows) {
                "agy-vault.dpapi"
            } else {
                "agy-vault.json"
            }))
            .unwrap()
        );
        // Backup provider is authenticated inside inspect. An exclusive
        // maintenance lock for that provider prevents durable restore; an
        // unrelated tool must not block it. Preview remains read-only.
        use acct_protocol::maintenance_cli::CliTool;
        let fixture_home = target.codex_accounts_root.parent().unwrap();
        fs::create_dir_all(fixture_home).unwrap();
        let exclusive = |tool: CliTool| {
            drop(crate::maintenance_cli::managed_run_guard(&target, tool).unwrap());
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(
                    fixture_home
                        .join(".loginferry-maintenance")
                        .join(format!("{}.lock", tool.as_str())),
                )
                .unwrap();
            file.try_lock().unwrap();
            file
        };
        let agy_gate = exclusive(CliTool::Agy);
        assert!(inspect(&target, &encrypted.name, pass, false).is_ok());
        assert!(matches!(
            inspect(&target, &encrypted.name, pass, true),
            Err(CoreError::PreflightBlocked { .. })
        ));
        assert_eq!(
            bytes_before,
            fs::read(target.data_dir.join(if cfg!(windows) {
                "agy-vault.dpapi"
            } else {
                "agy-vault.json"
            }))
            .unwrap()
        );
        drop(agy_gate);
        let _unrelated_codex = exclusive(CliTool::Codex);
        let applied = inspect(&target, &encrypted.name, pass, true).unwrap();
        assert_eq!(
            (applied.accounts, applied.skipped, applied.restored),
            (3, 1, 2)
        );
        assert_eq!(applied.details[1].alias, "971021-gcp");
        assert_eq!(applied.details[2].location.as_deref(), Some("eu"));
        let result = target_store.load().unwrap();
        assert!(result.active.as_ref() == Some(&active));
        assert_eq!(result.credentials.len(), 3);
        for original in [&global, &eu] {
            let slot = result
                .resolve_switch_target(original.selector.as_deref().unwrap())
                .unwrap()
                .1;
            assert_eq!(slot.token_payload, original.token_payload);
            assert_ne!(slot.credential_id, original.credential_id);
        }
        let repeat = inspect(&target, &encrypted.name, pass, true).unwrap();
        assert_eq!((repeat.restored, repeat.skipped), (0, 3));
        assert!(repeat
            .details
            .iter()
            .all(|d| d.reason == BackupItemReason::DuplicateGrant));

        // This target kept only a named GCP route (the primary was removed).
        // Restoring the old primary must retain its exact alias on store load,
        // not let the legacy route inferred from earlier slots rename it.
        let named_active = ActiveAgyRecord::new(
            &global,
            &global.token_payload,
            b"synthetic named current state",
        );
        target_store
            .save(&AgyVault {
                accounts: result.accounts.clone(),
                credentials: vec![global.clone()],
                active: Some(named_active.clone()),
                ..AgyVault::default()
            })
            .unwrap();
        let named_restore = inspect(&target, &encrypted.name, pass, true).unwrap();
        assert_eq!((named_restore.restored, named_restore.skipped), (2, 1));
        let reloaded = target_store.load().unwrap();
        assert!(reloaded.active.as_ref() == Some(&named_active));
        assert_eq!(
            reloaded
                .resolve_switch_target("971021")
                .unwrap()
                .1
                .token_payload,
            consumer.token_payload
        );
        assert_eq!(
            reloaded
                .resolve_switch_target("971021-gcp")
                .unwrap()
                .1
                .token_payload,
            global.token_payload
        );
        assert_eq!(
            reloaded
                .resolve_switch_target("971021-gcp-eu")
                .unwrap()
                .1
                .token_payload,
            eu.token_payload
        );
    }

    #[test]
    fn duplicate_alias_or_owner_is_skipped_before_publishing_headless_profiles() {
        let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let paths = Paths::from_dirs(
            temp.path().join("home"),
            temp.path().join("data"),
            None,
            None,
        );
        let profiles = || {
            [
                ("first", "one"),
                ("first", "two"),
                ("second", "one"),
                ("third", "two"),
            ]
            .into_iter()
            .map(|(alias, owner)| Profile {
                alias: alias.into(),
                auth: STANDARD.encode(crate::codex::tests::auth(owner, 1)),
            })
            .collect()
        };
        let run = |apply| {
            restore_codex_with(
                &paths,
                vec![],
                profiles(),
                apply,
                |slots, guard, alias, raw, reason| {
                    slots.restore_missing_with(guard, alias, raw, reason, || Ok(()))
                },
            )
            .unwrap()
        };
        assert_eq!(
            run(false)
                .iter()
                .filter(|d| d.decision == Decision::WouldRestore)
                .count(),
            2
        );
        assert!(!paths.codex_accounts_root.exists());
        assert_eq!(
            run(true)
                .iter()
                .filter(|d| d.decision == Decision::Restored)
                .count(),
            2
        );
        let slots = Headless::from_paths(&paths).unwrap();
        assert_eq!(slots.registered_slots().unwrap().len(), 2);
        assert_eq!(slots.verify("first").unwrap().account_id, "one");
        assert_eq!(slots.verify("third").unwrap().account_id, "two");
        assert_eq!(
            run(true)
                .iter()
                .filter(|d| d.decision == Decision::Restored)
                .count(),
            0
        );
    }
}

#[cfg(test)]
#[test]
fn duplicate_grant_backup_preview_and_apply_are_rejected_before_any_write() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = Paths::from_dirs(tmp.path().join("home"), tmp.path().join("data"), None, None);
    let profile = |alias: &str, raw: &[u8]| Profile {
        alias: alias.into(),
        auth: STANDARD.encode(raw),
    };
    let desktop = crate::codex::tests::auth("desktop", 1);
    let mut duplicate: serde_json::Value =
        serde_json::from_slice(&crate::codex::tests::auth("different", 2)).unwrap();
    let source: serde_json::Value = serde_json::from_slice(&desktop).unwrap();
    duplicate["tokens"]["refresh_token"] = source["tokens"]["refresh_token"].clone();
    let raw = encode_json(&duplicate).unwrap();
    for apply in [false, true] {
        let result = restore_codex_with(
            &paths,
            vec![profile("desktop", &desktop)],
            vec![
                profile("unique", &crate::codex::tests::auth("unique", 2)),
                profile("duplicate", &raw),
            ],
            apply,
            |_, _, _, _, _| panic!("shared grant must never publish"),
        )
        .unwrap();
        assert!(result
            .iter()
            .all(|item| item.decision == Decision::Conflict));
        assert!(result.iter().any(|item| item.reason == Reason::SharedGrant));
        // Apply may create only private lock metadata; preview creates none.
        if !apply {
            assert!(!paths.data_dir.exists());
        }
        assert!(
            !VaultStore::new(&paths.data_dir, &PlatformCrypto::default())
                .path
                .exists()
        );
        assert!(!paths.codex_accounts_root.exists());
    }
}
