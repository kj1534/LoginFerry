//! A preparation belongs to one account data directory and machine. The
//! provider's ordinary process/transaction guards remain authoritative.
use crate::{
    codex::{headless::Headless, service::Service},
    paths::Paths,
    vault::{atomic_write, decode_json, encode_json, read_bytes, remove_file, OperationLock},
    CoreError,
};
use acct_protocol::{AccountEntry, AccountScope, BatchSwitchReceipt, BoundSwitch, StateBackend};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

const TTL: u64 = 300;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Frozen {
    binding: BoundSwitch,
    // Only hashes of the actual version read inside the provider lock. Never
    // return them to the caller or put login material in confirmation files.
    versions: Vec<[u8; 32]>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ticket {
    id: String,
    machine: [u8; 32],
    created: u64,
    frozen: Frozen,
}

fn changed() -> CoreError {
    CoreError::blocked("The batch selection changed or cannot be confirmed; prepare it again")
}
pub(crate) struct Check<'a> {
    pub from: &'a str,
    pub to: &'a str,
    expected: Option<&'a Frozen>,
    found: Option<Frozen>,
}
impl Check<'_> {
    /// Must be called in the provider transaction, with both inputs used
    /// for the write still protected. Equal owners alone are not a version.
    pub(crate) fn observe(
        &mut self,
        mut from: AccountEntry,
        mut to: AccountEntry,
        backend: Option<StateBackend>,
        versions: &[&[u8]],
    ) -> Result<(), CoreError> {
        let valid = |row: &AccountEntry| {
            row.reauth_pending != Some(true)
                && row
                    .reauth_identity
                    .as_deref()
                    .is_some_and(|v| !v.is_empty())
                && row.reauth_identity == row.quota_identity
        };
        if from.alias != self.from
            || to.alias != self.to
            || !from.active
            || to.active
            || from.provider != to.provider
            || from.scope != to.scope
            || !valid(&from)
            || !valid(&to)
            || from.reauth_identity == to.reauth_identity
            || versions.is_empty()
        {
            return Err(changed());
        }
        // Save-button proofs have an independent lifetime. They must not be
        // persisted, returned or used in place of locked version checks.
        for row in [&mut from, &mut to] {
            row.login_save_state = None;
            row.login_save_binding = None;
        }
        let frozen = Frozen {
            binding: BoundSwitch {
                from,
                to,
                state_backend: backend,
            },
            versions: versions.iter().map(|v| Sha256::digest(v).into()).collect(),
        };
        if self.expected.is_some_and(|old| old != &frozen) {
            return Err(changed());
        }
        self.found = Some(frozen);
        Ok(())
    }
}
fn switch(paths: &Paths, scope: AccountScope, check: &mut Check<'_>) -> Result<(), CoreError> {
    let dry_run = check.expected.is_none();
    match scope {
        AccountScope::Headless => Headless::from_paths(paths)?.batch_default(check, dry_run),
        AccountScope::Desktop => Service::from_paths(paths)?.batch_switch(check, dry_run),
    }
}
fn now() -> Result<u64, CoreError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| changed())
}
// Reject moving an outstanding file to another machine. SSH still enforces its
// own configured host-key verification; this fingerprint is not authentication.
pub(crate) fn machine() -> Result<[u8; 32], CoreError> {
    #[cfg(target_os = "linux")]
    let raw = {
        let boot = std::fs::read("/proc/sys/kernel/random/boot_id")?;
        let machine = std::fs::read("/etc/machine-id")?;
        if boot.len() < 32 || machine.len() < 32 {
            return Err(changed());
        }
        [boot, machine].concat()
    };
    #[cfg(windows)]
    let raw = {
        use windows_sys::Win32::System::Registry::{
            RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY,
        };
        let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
        let key = wide(r"SOFTWARE\Microsoft\Cryptography");
        let field = wide("MachineGuid");
        let mut value = [0u16; 96];
        let mut bytes = (value.len() * 2) as u32;
        // SAFETY: key/value are nul-terminated, the byte count bounds the
        // aligned writable buffer, and no borrowed handle escapes.
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                field.as_ptr(),
                RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
                std::ptr::null_mut(),
                value.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        if rc != 0 || bytes < 4 || bytes as usize > value.len() * 2 {
            return Err(changed());
        }
        String::from_utf16(&value[..bytes as usize / 2])
            .map_err(|_| changed())?
            .trim_end_matches('\0')
            .as_bytes()
            .to_vec()
    };
    #[cfg(not(any(windows, target_os = "linux")))]
    let raw: Vec<u8> = Vec::new();
    if raw.len() < 32 {
        return Err(changed());
    }
    Ok(Sha256::digest(raw).into())
}
pub(crate) fn principal() -> Result<Vec<u8>, CoreError> {
    #[cfg(windows)]
    {
        crate::codex::platform::effective_sid()
    }
    #[cfg(unix)]
    // SAFETY: geteuid has no pointer arguments.
    {
        Ok(unsafe { libc::geteuid() }.to_be_bytes().to_vec())
    }
}
fn target_context(paths: &Paths) -> Result<[u8; 32], CoreError> {
    let uid = principal()?;
    let mut hash = Sha256::new();
    hash.update(machine()?);
    hash.update((uid.len() as u64).to_be_bytes());
    hash.update(uid);
    for dir in [
        &paths.data_dir,
        &paths.codex_accounts_root,
        &paths.codex_desktop_home,
    ] {
        let dir = crate::vault::resolved_root(dir)?;
        let bytes = dir.as_os_str().as_encoded_bytes();
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    Ok(hash.finalize().into())
}
pub fn prepare(
    paths: &Paths,
    scope: AccountScope,
    from: &str,
    to: &str,
) -> Result<BatchSwitchReceipt, CoreError> {
    let device = target_context(paths)?;
    let _lock = OperationLock::at(&paths.data_dir, "batch-switch.lock")?;
    let mut check = Check {
        from,
        to,
        expected: None,
        found: None,
    };
    switch(paths, scope, &mut check)?;
    let frozen = check.found.ok_or_else(changed)?;
    let mut random = [0u8; 24];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| CoreError::Internal("OS randomness unavailable".into()))?;
    let id = random
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let ticket = Ticket {
        id: id.clone(),
        created: now()?,
        machine: device,
        frozen,
    };
    atomic_write(
        &paths.data_dir.join("batch-switch.pending.json"),
        &encode_json(&ticket)?,
    )?;
    Ok(BatchSwitchReceipt {
        confirmation: id,
        binding: ticket.frozen.binding,
        committed: false,
    })
}
pub fn commit(paths: &Paths, id: &str) -> Result<BatchSwitchReceipt, CoreError> {
    if !acct_protocol::valid_batch_confirmation(id) {
        return Err(changed());
    }
    let _lock = OperationLock::at(&paths.data_dir, "batch-switch.lock")?;
    let path = paths.data_dir.join("batch-switch.pending.json");
    let raw = read_bytes(&path, true)?.ok_or_else(changed)?;
    let ticket: Ticket = decode_json(&raw, "batch switch preparation")?;
    if ticket.id != id {
        return Err(changed());
    }
    // Burn before any write, even if validation/the provider fails or the caller disconnects.
    remove_file(&path)?;
    if !now()?
        .checked_sub(ticket.created)
        .is_some_and(|age| age < TTL)
        || ticket.machine != target_context(paths)?
    {
        return Err(changed());
    }
    let binding = &ticket.frozen.binding;
    let mut check = Check {
        from: &binding.from.alias,
        to: &binding.to.alias,
        expected: Some(&ticket.frozen),
        found: None,
    };
    switch(paths, binding.to.scope.ok_or_else(changed)?, &mut check)?;
    Ok(BatchSwitchReceipt {
        confirmation: id.into(),
        binding: ticket.frozen.binding,
        committed: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codex::tests::auth;
    use std::fs;
    fn profiles() -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let paths = Paths::from_dirs(dir.path().to_owned(), dir.path().join("data"), None, None);
        for name in ["a", "b"] {
            let home = paths.codex_accounts_root.join(name);
            fs::create_dir_all(&home).unwrap();
            fs::write(home.join("auth.json"), auth(name, 1)).unwrap();
        }
        Headless::from_paths(&paths)
            .unwrap()
            .switch_default("a", false)
            .unwrap();
        (dir, paths)
    }
    fn prep(p: &Paths) -> String {
        let r = prepare(p, AccountScope::Headless, "a", "b").unwrap();
        assert!(!r.committed);
        assert_eq!(r.binding.from.alias, "a");
        assert_eq!(r.binding.to.alias, "b");
        r.confirmation
    }
    fn default(p: &Paths) -> String {
        Headless::from_paths(p)
            .unwrap()
            .default_alias()
            .unwrap()
            .unwrap()
    }
    #[test]
    fn one_time_commit_is_local_exact_and_does_not_rewrite_auth() {
        let (_d, p) = profiles();
        let (_other, other) = profiles();
        let previous = prep(&p);
        let latest = prep(&p);
        assert!(commit(&p, &previous).is_err());
        assert!(commit(&other, &latest).is_err());
        let ticket = fs::read_to_string(p.data_dir.join("batch-switch.pending.json")).unwrap();
        for word in ["synthetic-access", "refresh_token", "demo."] {
            assert!(!ticket.contains(word));
        }
        assert_eq!(default(&p), "a");
        let result = commit(&p, &latest).unwrap();
        assert!(result.committed);
        assert_eq!(default(&p), "b");
        assert!(commit(&p, &latest).is_err());
        for name in ["a", "b"] {
            assert_eq!(
                fs::read(p.codex_accounts_root.join(name).join("auth.json")).unwrap(),
                auth(name, 1)
            );
        }
    }
    #[test]
    fn both_same_owner_rotations_changed_default_and_slot_contention_fail_closed() {
        for (alias, hold) in [("a", false), ("b", false), ("a", true), ("b", true)] {
            let (_d, p) = profiles();
            let id = prep(&p);
            let slots = Headless::from_paths(&p).unwrap();
            let _slot = if hold {
                Some(slots.slot_lock(alias).unwrap())
            } else {
                fs::write(
                    p.codex_accounts_root.join(alias).join("auth.json"),
                    auth(alias, 2),
                )
                .unwrap();
                None
            };
            assert!(commit(&p, &id).is_err());
            assert!(commit(&p, &id).is_err());
            assert_eq!(default(&p), "a");
        }
        let (_d, p) = profiles();
        let id = prep(&p);
        Headless::from_paths(&p)
            .unwrap()
            .switch_default("b", false)
            .unwrap();
        assert!(commit(&p, &id).is_err());
    }
    #[test]
    fn stale_future_or_other_machine_ticket_cannot_commit() {
        for mode in [0, 1, 2] {
            let (_d, p) = profiles();
            let id = prep(&p);
            let file = p.data_dir.join("batch-switch.pending.json");
            let mut t: Ticket = decode_json(&fs::read(&file).unwrap(), "fixture").unwrap();
            match mode {
                0 => t.created -= TTL,
                1 => t.created += 60,
                _ => t.machine = [0; 32],
            }
            atomic_write(&file, &encode_json(&t).unwrap()).unwrap();
            assert!(commit(&p, &id).is_err());
            assert_eq!(default(&p), "a");
            assert!(!file.exists());
        }
    }
    #[test]
    fn copied_ticket_same_user_same_homes_different_data_directory_is_rejected() {
        let (dir, p) = profiles();
        let id = prep(&p);
        let mut other = p.clone();
        other.data_dir = dir.path().join("second-store");
        fs::create_dir(&other.data_dir).unwrap();
        for file in ["batch-switch.pending.json", "headless-default.json"] {
            fs::copy(p.data_dir.join(file), other.data_dir.join(file)).unwrap();
        }
        assert!(commit(&other, &id).is_err());
        assert_eq!(default(&other), "a");
        assert!(commit(&p, &id).is_ok());
        assert_eq!(default(&p), "b");
    }
    #[test]
    fn concurrent_consumers_cannot_apply_twice() {
        let (_d, p) = profiles();
        let id = prep(&p);
        let gate = std::sync::Barrier::new(2);
        std::thread::scope(|s| {
            let first = s.spawn(|| {
                gate.wait();
                commit(&p, &id).is_ok()
            });
            gate.wait();
            let second = commit(&p, &id).is_ok();
            assert_ne!(first.join().unwrap(), second);
        });
        assert_eq!(default(&p), "b");
    }
    #[test]
    fn desktop_binds_exact_live_version_and_uses_the_existing_transaction() {
        for change in [false, true] {
            let (_dir, service) = crate::codex::tests::batch_desktop_fixture();
            let mut preview = Check {
                from: "Alpha",
                to: "Beta",
                expected: None,
                found: None,
            };
            service.batch_switch(&mut preview, true).unwrap();
            let frozen = preview.found.unwrap();
            if change {
                fs::write(service.home.join("auth.json"), auth("alpha", 2)).unwrap();
            }
            let mut commit = Check {
                from: "Alpha",
                to: "Beta",
                expected: Some(&frozen),
                found: None,
            };
            assert_eq!(service.batch_switch(&mut commit, false).is_err(), change);
            assert_eq!(
                service.current().unwrap().unwrap().account_id,
                if change { "alpha" } else { "beta" }
            );
        }
    }
}
