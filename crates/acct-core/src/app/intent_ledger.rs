//! Shared local durable switch-ticket bookkeeping. A provider owns the exact
//! binding and native transaction. This module owns one-use ticket history,
//! schema validation, private version hashes and durable file replacement.
use crate::{
    app::batch_switch,
    native_lock::owner_digest,
    paths::Paths,
    vault::{atomic_write, decode_json, encode_json, read_bytes, resolved_root},
    CoreError,
};
use acct_protocol::SwitchIntentState;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const TTL: u64 = 300;
pub(crate) const HISTORY_LIMIT: usize = 64;

pub(crate) trait IntentReceipt<B> {
    const MAX_CURRENT: usize;
    fn scope(binding: &B) -> u8;
    fn binding(&self) -> &B;
    fn confirmation(&self) -> &str;
    fn committed(&self) -> bool;
    fn expires_at(&self) -> u64;
    fn valid(&self) -> bool;
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Frozen<B> {
    pub(crate) binding: B,
    // Private version evidence. Never part of a wire receipt.
    pub(crate) versions: Vec<[u8; 32]>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ticket<B, R> {
    pub(crate) version: u32,
    pub(crate) created: u64,
    pub(crate) history_context: String,
    pub(crate) state: SwitchIntentState,
    pub(crate) frozen: Frozen<B>,
    pub(crate) receipt: R,
}

impl<B: PartialEq, R: IntentReceipt<B>> Ticket<B, R> {
    fn valid(&self) -> bool {
        self.version == 1
            && is_hex(&self.history_context)
            && !self.frozen.versions.is_empty()
            && self.receipt.binding() == &self.frozen.binding
            && self.receipt.valid()
            && self.created.checked_add(TTL) == Some(self.receipt.expires_at())
            && match self.state {
                SwitchIntentState::Prepared | SwitchIntentState::Consumed => {
                    !self.receipt.committed()
                }
                SwitchIntentState::Committed => self.receipt.committed(),
                _ => false,
            }
    }
    pub(crate) fn fresh(&self, at: u64) -> bool {
        at.checked_sub(self.created).is_some_and(|age| age < TTL)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Book<B, R> {
    pub(crate) current: Vec<Ticket<B, R>>,
    pub(crate) history: Vec<Archived<R>>,
}
impl<B, R> Default for Book<B, R> {
    fn default() -> Self {
        Self {
            current: Vec::new(),
            history: Vec::new(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Archived<R> {
    pub(crate) history_context: String,
    pub(crate) state: SwitchIntentState,
    pub(crate) receipt: R,
}

fn is_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl<B: PartialEq, R: IntentReceipt<B>> Book<B, R> {
    pub(crate) fn valid(&self) -> bool {
        let mut ids = std::collections::BTreeSet::new();
        self.current.len() <= R::MAX_CURRENT
            && self.history.len() <= HISTORY_LIMIT
            && self.current.iter().enumerate().all(|(i, ticket)| {
                ticket.valid()
                    && ids.insert(ticket.receipt.confirmation())
                    && self.current.iter().skip(i + 1).all(|other| {
                        R::scope(&other.frozen.binding) != R::scope(&ticket.frozen.binding)
                    })
            })
            && self.history.iter().all(|archived| {
                ids.insert(archived.receipt.confirmation())
                    && is_hex(&archived.history_context)
                    && archived.receipt.valid()
                    && match archived.state {
                        SwitchIntentState::Consumed => !archived.receipt.committed(),
                        SwitchIntentState::Committed => archived.receipt.committed(),
                        _ => false,
                    }
            })
    }
    pub(crate) fn new_ticket(&mut self, ticket: Ticket<B, R>) {
        if let Some(index) = self
            .current
            .iter()
            .position(|old| R::scope(&old.frozen.binding) == R::scope(&ticket.frozen.binding))
        {
            let old = self.current.remove(index);
            if matches!(
                old.state,
                SwitchIntentState::Consumed | SwitchIntentState::Committed
            ) {
                self.history.push(Archived {
                    history_context: old.history_context,
                    state: old.state,
                    receipt: old.receipt,
                });
                if self.history.len() > HISTORY_LIMIT {
                    self.history.remove(0);
                }
            }
        }
        self.current.push(ticket);
    }
}

pub(crate) fn read_book<B: PartialEq + DeserializeOwned, R: IntentReceipt<B> + DeserializeOwned>(
    path: &Path,
    label: &str,
) -> Result<Option<Book<B, R>>, CoreError> {
    let Some(raw) = read_bytes(path, true)? else {
        return Ok(None);
    };
    let book: Book<B, R> = decode_json(&raw, label)?;
    if !book.valid() {
        return Err(CoreError::RecoveryRequired("The switch intent ledger is inconsistent; preserve it and inspect the current device state".into()));
    }
    Ok(Some(book))
}

pub(crate) fn persist<B: PartialEq + Serialize, R: IntentReceipt<B> + Serialize>(
    path: &Path,
    book: &Book<B, R>,
) -> Result<(), CoreError> {
    if !book.valid() {
        return Err(CoreError::blocked(
            "The switch intent ledger cannot be confirmed; inspect the device",
        ));
    }
    atomic_write(path, &encode_json(book)?)
}

pub(crate) fn now() -> Result<u64, CoreError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| CoreError::blocked("The current switch review time could not be confirmed"))
}

pub(crate) fn new_confirmation() -> Result<String, CoreError> {
    let mut random = [0u8; 24];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| CoreError::Internal("OS randomness unavailable".into()))?;
    Ok(random.iter().map(|b| format!("{b:02x}")).collect())
}

pub(crate) fn add(hash: &mut Sha256, value: &[u8]) {
    hash.update((value.len() as u64).to_be_bytes());
    hash.update(value);
}

pub(crate) fn version_digests(domain: &[u8], versions: &[Option<&[u8]>]) -> Vec<[u8; 32]> {
    versions
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let mut h = Sha256::new();
            h.update(domain);
            h.update((index as u64).to_be_bytes());
            match value {
                Some(raw) => {
                    h.update([1]);
                    add(&mut h, raw);
                }
                None => h.update([0]),
            }
            h.finalize().into()
        })
        .collect()
}

/// Stable location of a historical receipt, not permission to execute.
/// Do not include the boot, current CLI image or current provider home.
pub(crate) fn history_context(
    paths: &Paths,
    create_owner: bool,
    domain: &[u8],
) -> Result<String, CoreError> {
    let unavailable = || CoreError::blocked("The switch intent data owner could not be confirmed");
    let data = resolved_root(&paths.data_dir)?;
    let owner = owner_digest(&data, create_owner)?.ok_or_else(unavailable)?;
    let mut hash = Sha256::new();
    hash.update(domain);
    #[cfg(target_os = "linux")]
    {
        let machine = std::fs::read("/etc/machine-id")?;
        if machine.len() < 32 {
            return Err(unavailable());
        }
        add(&mut hash, &machine);
    }
    #[cfg(not(target_os = "linux"))]
    add(&mut hash, &batch_switch::machine()?);
    add(&mut hash, &batch_switch::principal()?);
    add(&mut hash, owner.as_bytes());
    add(&mut hash, data.as_os_str().as_encoded_bytes());
    Ok(format!("{:x}", hash.finalize()))
}
