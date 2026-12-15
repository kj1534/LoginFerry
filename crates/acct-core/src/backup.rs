//! Portable credential backups. Version 1 authenticates the fixed header,
//! including a fresh salt and nonce. Recovery never replaces a live login.
use std::{
    collections::BTreeSet,
    fs,
    io::{self, IsTerminal, Read},
    num::NonZeroU32,
    path::PathBuf,
};

use acct_protocol::{AccountProvider, BackupData, BackupFile, BackupListData};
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
        headless::{same_alias, Headless},
        identity::parse_auth,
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
            let slots = Headless::from_paths(paths)?;
            for (alias, home) in slots.registered_slots()? {
                let _idle = slots.slot_lock(&alias)?;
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

fn restore_codex(
    paths: &Paths,
    desktop: Vec<Profile>,
    headless: Vec<Profile>,
    apply: bool,
) -> Result<usize, CoreError> {
    let crypto = PlatformCrypto::default();
    let store = VaultStore::new(&paths.data_dir, &crypto);
    let mut vault = store.load()?;
    let slots = Headless::from_paths(paths)?;
    let live = read_bytes(&paths.codex_desktop_home.join("auth.json"), true)?
        .as_deref()
        .map(parse_auth)
        .transpose()?
        .map(|id| id.owner());
    let mut occupied = BTreeSet::new();
    for (_, home) in slots.registered_slots()? {
        if let Some(raw) = read_bytes(&home.join("auth.json"), true)? {
            occupied.insert(parse_auth(&raw)?.owner());
        }
    }
    let mut added = 0;
    for profile in desktop {
        let (raw, owner) = profile.decode()?;
        if live.as_ref() == Some(&owner)
            || vault.accounts.contains_key(&owner)
            || vault.accounts.iter().any(|(key, known)| {
                *key == profile.alias || known.alias == profile.alias || known.alias == owner
            })
        {
            continue;
        }
        vault.put_account(&raw, &profile.alias, false)?;
        added += 1;
    }
    // Validate the entire input before publishing any new profiles.
    let mut staged = Vec::new();
    for profile in headless {
        let (raw, owner) = profile.decode()?;
        let home = slots.home(&profile.alias)?;
        if home.try_exists()?
            || staged
                .iter()
                .any(|(alias, _): &(String, _)| same_alias(alias, &profile.alias))
            || !occupied.insert(owner)
        {
            continue;
        }
        staged.push((profile.alias, raw));
    }
    if apply {
        if added > 0 {
            store.save(&vault)?;
        }
        for (alias, raw) in &staged {
            slots.restore_missing(alias, raw)?;
        }
    }
    Ok(added + staged.len())
}

pub fn inspect(
    paths: &Paths,
    name: &str,
    passphrase: &[u8],
    apply: bool,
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
    let _guard = if apply {
        Some(OperationLock::acquire(&paths.data_dir)?)
    } else {
        OperationLock::acquire_existing_shared(&paths.data_dir)?
    };
    Journal::new(&paths.data_dir, &PlatformCrypto::default()).require_clear()?;
    let available = match archive.payload {
        Payload::Codex { desktop, headless } => restore_codex(paths, desktop, headless, apply)?,
        Payload::Agy {
            accounts,
            credentials,
        } => {
            require_tx_clear(&paths.data_dir)?;
            let store = AgyStore::new(paths);
            let mut vault = store.load()?;
            let added = slots::restore_missing(&mut vault, accounts, credentials)?;
            if apply && added > 0 {
                store.save(&vault)?;
            }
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
        assert_eq!(restore_codex(&paths, vec![], profiles(), false).unwrap(), 2);
        assert!(!paths.codex_accounts_root.exists());
        assert_eq!(restore_codex(&paths, vec![], profiles(), true).unwrap(), 2);
        let slots = Headless::from_paths(&paths).unwrap();
        assert_eq!(slots.registered_slots().unwrap().len(), 2);
        assert_eq!(slots.verify("first").unwrap().account_id, "one");
        assert_eq!(slots.verify("third").unwrap().account_id, "two");
        assert_eq!(restore_codex(&paths, vec![], profiles(), true).unwrap(), 0);
    }
}
