//! Single-use Codex switch intent. The provider's existing guarded switch is
//! still the only writer. A burned ticket is never permission to resubmit.
use crate::{
    app::{
        batch_switch,
        intent_ledger::{self, add, new_confirmation, now, IntentReceipt, TTL},
    },
    codex::{headless::Headless, service::Service},
    native_lock::object_fingerprint,
    paths::Paths,
    vault::{resolved_root, OperationLock},
    CoreError,
};
use acct_protocol::{
    valid_switch_confirmation, valid_switch_intent_binding, valid_switch_intent_receipt,
    valid_switch_intent_request, StateBackend, SwitchData, SwitchIntentAccount,
    SwitchIntentBinding, SwitchIntentInspection, SwitchIntentReceipt, SwitchIntentRequest,
    SwitchIntentState, SwitchScope,
};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, sync::OnceLock};

const FILE: &str = "codex-switch-intent.v1.json";
const LOCK: &str = "codex-switch-intent.lock";
#[cfg(test)]
use intent_ledger::HISTORY_LIMIT;

fn changed() -> CoreError {
    CoreError::blocked("The Codex switch intent changed or cannot be confirmed; inspect the current state and prepare a new selection")
}

type Frozen = intent_ledger::Frozen<SwitchIntentBinding>;
type Ticket = intent_ledger::Ticket<SwitchIntentBinding, SwitchIntentReceipt>;
type Book = intent_ledger::Book<SwitchIntentBinding, SwitchIntentReceipt>;

impl IntentReceipt<SwitchIntentBinding> for SwitchIntentReceipt {
    const MAX_CURRENT: usize = 2;
    fn scope(binding: &SwitchIntentBinding) -> u8 {
        match binding.request.scope {
            SwitchScope::Desktop => 0,
            SwitchScope::HeadlessDefault => 1,
        }
    }
    fn binding(&self) -> &SwitchIntentBinding {
        &self.binding
    }
    fn confirmation(&self) -> &str {
        &self.confirmation
    }
    fn committed(&self) -> bool {
        self.committed
    }
    fn expires_at(&self) -> u64 {
        self.expires_at
    }
    fn valid(&self) -> bool {
        valid_switch_intent_receipt(self)
    }
}

pub(crate) fn executable_digest() -> Result<[u8; 32], CoreError> {
    static IMAGE: OnceLock<Option<[u8; 32]>> = OnceLock::new();
    IMAGE
        .get_or_init(|| {
            // Linux's proc handle opens the executing image, not a replacement
            // installed at the original pathname while this process is alive.
            #[cfg(target_os = "linux")]
            let path = std::path::PathBuf::from("/proc/self/exe");
            #[cfg(not(target_os = "linux"))]
            let path = std::env::current_exe().ok()?;
            let mut file = File::open(path).ok()?;
            let mut sha = Sha256::new();
            let mut buf = [0; 64 * 1024];
            loop {
                let n = file.read(&mut buf).ok()?;
                if n == 0 {
                    break;
                }
                sha.update(&buf[..n]);
            }
            Some(sha.finalize().into())
        })
        .ok_or_else(changed)
}

/// Stable location of a historical receipt, not permission to execute again.
/// A normal reboot, executable update or a later change of provider home
/// cannot erase a recorded outcome belonging to this actual data owner.
fn history_context(paths: &Paths, create_owner: bool) -> Result<String, CoreError> {
    intent_ledger::history_context(
        paths,
        create_owner,
        b"LoginFerry.codex-switch-intent.history.v1\0",
    )
}

fn context(paths: &Paths, scope: SwitchScope, create_owner: bool) -> Result<String, CoreError> {
    let mut hash = Sha256::new();
    hash.update(b"LoginFerry.codex-switch-intent.context.v1\0");
    add(&mut hash, history_context(paths, create_owner)?.as_bytes());
    add(&mut hash, &batch_switch::machine()?);
    add(&mut hash, &crate::app::intent_context::boot_generation()?);
    add(&mut hash, env!("CARGO_PKG_VERSION").as_bytes());
    add(&mut hash, &executable_digest()?);
    // Desktop also checks the roster to avoid publishing a shared grant
    // owned by an isolated profile. Headless default only uses its roster.
    let roots = match scope {
        SwitchScope::Desktop => vec![&paths.codex_desktop_home, &paths.codex_accounts_root],
        SwitchScope::HeadlessDefault => vec![&paths.codex_accounts_root],
    };
    for path in roots {
        let path = resolved_root(path)?;
        add(&mut hash, path.as_os_str().as_encoded_bytes());
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {
                hash.update([1]);
                add(&mut hash, &object_fingerprint(&path)?);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => hash.update([0]),
            Err(error) => return Err(error.into()),
        }
    }
    add(
        &mut hash,
        match scope {
            SwitchScope::Desktop => b"desktop",
            SwitchScope::HeadlessDefault => b"headless-default",
        },
    );
    Ok(format!("{:x}", hash.finalize()))
}

pub(crate) struct Check<'a> {
    pub(crate) request: &'a SwitchIntentRequest,
    paths: Option<&'a Paths>,
    context_id: String,
    expected: Option<Frozen>,
    found: Option<Frozen>,
}

impl<'a> Check<'a> {
    pub(crate) fn dry_run(&self) -> bool {
        self.expected.is_none()
    }

    /// Called inside the provider's existing locks, after its final CAS read
    /// and before any native journal or pointer write.
    pub(crate) fn observe(
        &mut self,
        current: Option<SwitchIntentAccount>,
        target: SwitchIntentAccount,
        effective_backend: Option<StateBackend>,
        effective_source_owner: Option<String>,
        versions: &[Option<&[u8]>],
    ) -> Result<(), CoreError> {
        if self.found.is_some()
            || versions.is_empty()
            || self.paths.is_some_and(|paths| {
                context(paths, self.request.scope, false).as_ref().ok() != Some(&self.context_id)
            })
        {
            return Err(changed());
        }
        let binding = SwitchIntentBinding {
            request: self.request.clone(),
            current,
            target,
            effective_backend,
            effective_source_owner,
            context_id: self.context_id.clone(),
        };
        if !valid_switch_intent_binding(&binding) {
            return Err(changed());
        }
        let versions = intent_ledger::version_digests(
            b"LoginFerry.codex-switch-intent.version.v1\0",
            versions,
        );
        let frozen = Frozen { binding, versions };
        if self.expected.as_ref().is_some_and(|old| old != &frozen) {
            return Err(changed());
        }
        self.found = Some(frozen);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn test_prepare(request: &'a SwitchIntentRequest) -> Self {
        Self {
            request,
            paths: None,
            context_id: "a".repeat(64),
            expected: None,
            found: None,
        }
    }
    #[cfg(test)]
    pub(crate) fn into_test_commit(self) -> Self {
        Self {
            expected: Some(self.found.expect("prepared under provider lock")),
            found: None,
            ..self
        }
    }
}

fn switch(paths: &Paths, check: &mut Check<'_>) -> Result<SwitchData, CoreError> {
    match check.request.scope {
        SwitchScope::Desktop => Service::from_paths(paths)?.switch_intent(check),
        SwitchScope::HeadlessDefault => Headless::from_paths(paths)?.switch_intent(check),
    }
}

fn read_book(path: &std::path::Path) -> Result<Option<Book>, CoreError> {
    intent_ledger::read_book(path, "Codex switch intent ledger")
}
fn persist(path: &std::path::Path, book: &Book) -> Result<(), CoreError> {
    intent_ledger::persist(path, book)
}

pub fn prepare(
    paths: &Paths,
    request: SwitchIntentRequest,
) -> Result<SwitchIntentReceipt, CoreError> {
    if !valid_switch_intent_request(&request) {
        return Err(CoreError::InvalidArgs(
            "Invalid Codex switch intent options".into(),
        ));
    }
    let _lock = OperationLock::at(&paths.data_dir, LOCK)?;
    let path = paths.data_dir.join(FILE);
    // Never overwrite malformed durable evidence to manufacture a new preview.
    let mut book = read_book(&path)?.unwrap_or_default();
    let history_context = history_context(paths, true)?;
    let context_id = context(paths, request.scope, false)?;
    let mut check = Check {
        request: &request,
        paths: Some(paths),
        context_id,
        expected: None,
        found: None,
    };
    let result = switch(paths, &mut check)?;
    let frozen = check.found.ok_or_else(changed)?;
    if context(paths, request.scope, false)? != frozen.binding.context_id {
        return Err(changed());
    }
    let confirmation = new_confirmation()?;
    let created = now()?;
    let receipt = SwitchIntentReceipt {
        confirmation,
        expires_at: created.checked_add(TTL).ok_or_else(changed)?,
        binding: frozen.binding.clone(),
        result,
        committed: false,
    };
    let ticket = Ticket {
        version: 1,
        created,
        history_context,
        state: SwitchIntentState::Prepared,
        frozen,
        receipt: receipt.clone(),
    };
    book.new_ticket(ticket);
    persist(&path, &book)?;
    Ok(receipt)
}

pub fn commit(paths: &Paths, id: &str) -> Result<SwitchIntentReceipt, CoreError> {
    if !valid_switch_confirmation(id) {
        return Err(changed());
    }
    let _lock = OperationLock::at(&paths.data_dir, LOCK)?;
    let path = paths.data_dir.join(FILE);
    let mut book = read_book(&path)?.ok_or_else(changed)?;
    let index = book
        .current
        .iter()
        .position(|ticket| {
            ticket.receipt.confirmation == id && ticket.state == SwitchIntentState::Prepared
        })
        .ok_or_else(changed)?;
    let ticket = &book.current[index];
    let binding = &ticket.frozen.binding;
    // A caller using the wrong home, image or data owner cannot burn a
    // legitimate ticket. A real prepared intent must still be current.
    if !ticket.fresh(now()?) || context(paths, binding.request.scope, false)? != binding.context_id
    {
        return Err(changed());
    }
    let request = binding.request.clone();
    let mut check = Check {
        request: &request,
        paths: Some(paths),
        context_id: binding.context_id.clone(),
        expected: Some(ticket.frozen.clone()),
        found: None,
    };
    // Durable burn precedes all native writes. No rejected locked validation,
    // timeout or lost response can admit this ID again.
    book.current[index].state = SwitchIntentState::Consumed;
    persist(&path, &book)?;
    let result = switch(paths, &mut check)?;
    let ticket = &mut book.current[index];
    if check.found.as_ref() != Some(&ticket.frozen)
        || context(paths, request.scope, false)? != ticket.frozen.binding.context_id
    {
        return Err(CoreError::CommandFailed("The Codex switch may have been applied; inspect the current device state before another operation".into()));
    }
    ticket.receipt.result = result;
    ticket.receipt.committed = true;
    ticket.state = SwitchIntentState::Committed;
    let receipt = ticket.receipt.clone();
    // A failure here leaves Consumed in place: the operation might already
    // be complete, but without durable confirmation no success is claimed.
    persist(&path, &book)?;
    Ok(receipt)
}

pub fn inspect(paths: &Paths, id: &str) -> Result<SwitchIntentInspection, CoreError> {
    if !valid_switch_confirmation(id) {
        return Err(changed());
    }
    let unknown = || SwitchIntentInspection {
        confirmation: id.into(),
        state: SwitchIntentState::Unknown,
        receipt: None,
    };
    let Some(_lock) = OperationLock::shared_if_present(&paths.data_dir, LOCK)? else {
        return Ok(unknown());
    };
    let Some(book) = read_book(&paths.data_dir.join(FILE))? else {
        return Ok(unknown());
    };
    let Ok(owner) = history_context(paths, false) else {
        return Ok(unknown());
    };
    let terminal = |state, receipt| SwitchIntentInspection {
        confirmation: id.into(),
        state,
        receipt: (state == SwitchIntentState::Committed).then_some(receipt),
    };
    if let Some(archived) = book
        .history
        .into_iter()
        .find(|value| value.receipt.confirmation == id)
    {
        return Ok(if archived.history_context == owner {
            terminal(archived.state, archived.receipt)
        } else {
            unknown()
        });
    }
    let Some(ticket) = book
        .current
        .into_iter()
        .find(|value| value.receipt.confirmation == id)
    else {
        return Ok(unknown());
    };
    if ticket.history_context != owner {
        return Ok(unknown());
    }
    if ticket.state != SwitchIntentState::Prepared {
        return Ok(terminal(ticket.state, ticket.receipt));
    }
    // The executable/boot/physical provider context governs only a prepared
    // write. A different caller context gets Unknown without invalidating
    // the still-live ticket on its actual original execution context.
    if context(paths, ticket.frozen.binding.request.scope, false)
        .as_ref()
        .ok()
        != Some(&ticket.frozen.binding.context_id)
    {
        return Ok(unknown());
    }
    let state = if !ticket.fresh(now()?) {
        SwitchIntentState::Expired
    } else {
        SwitchIntentState::Prepared
    };
    let receipt = (state == SwitchIntentState::Prepared).then_some(ticket.receipt);
    Ok(SwitchIntentInspection {
        confirmation: id.into(),
        state,
        receipt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codex::tests::auth;
    use std::{
        fs,
        sync::{Arc, Barrier},
        thread,
    };

    fn profiles(default: Option<&str>) -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let paths = Paths::from_dirs(dir.path().to_owned(), dir.path().join("data"), None, None);
        for name in ["a", "b"] {
            let home = paths.codex_accounts_root.join(name);
            fs::create_dir_all(&home).unwrap();
            fs::write(home.join("auth.json"), auth(name, 1)).unwrap();
        }
        if let Some(alias) = default {
            Headless::from_paths(&paths)
                .unwrap()
                .switch_default(alias, false)
                .unwrap();
        }
        (dir, paths)
    }

    fn request(alias: &str) -> SwitchIntentRequest {
        SwitchIntentRequest {
            scope: SwitchScope::HeadlessDefault,
            target_alias: alias.into(),
            source_owner: None,
            state_backend: None,
            apply_saved: false,
        }
    }
    fn default(paths: &Paths) -> Option<String> {
        Headless::from_paths(paths)
            .unwrap()
            .default_alias()
            .unwrap()
    }
    fn saved(paths: &Paths, alias: &str) -> Vec<u8> {
        fs::read(paths.codex_accounts_root.join(alias).join("auth.json")).unwrap()
    }
    fn prep(paths: &Paths) -> SwitchIntentReceipt {
        let result = prepare(paths, request("b")).unwrap();
        assert!(!result.committed);
        assert!(result.result.dry_run);
        assert_eq!(result.binding.target.alias, "b");
        result
    }

    #[test]
    fn verified_absent_default_can_be_prepared_and_changed_once() {
        let (_dir, p) = profiles(None);
        let a = saved(&p, "a");
        let b = saved(&p, "b");
        let receipt = prep(&p);
        assert!(receipt.binding.current.is_none());
        assert!(default(&p).is_none());
        let inspection = inspect(&p, &receipt.confirmation).unwrap();
        assert_eq!(inspection.state, SwitchIntentState::Prepared);
        assert_eq!(inspection.receipt.as_ref(), Some(&receipt));
        let committed = commit(&p, &receipt.confirmation).unwrap();
        assert!(committed.committed && !committed.result.dry_run);
        assert_eq!(committed.binding, receipt.binding);
        assert_eq!(default(&p).as_deref(), Some("b"));
        let inspected = inspect(&p, &receipt.confirmation).unwrap();
        assert_eq!(inspected.state, SwitchIntentState::Committed);
        assert_eq!(inspected.receipt, Some(committed));
        assert!(commit(&p, &receipt.confirmation).is_err());
        assert_eq!(saved(&p, "a"), a);
        assert_eq!(saved(&p, "b"), b);
    }

    #[test]
    fn a_missing_receipt_is_read_only_and_unknown() {
        let (_dir, p) = profiles(None);
        let id = "1".repeat(48);
        let inspected = inspect(&p, &id).unwrap();
        assert_eq!(inspected.state, SwitchIntentState::Unknown);
        assert!(inspected.receipt.is_none());
        assert!(!p.data_dir.exists());
    }

    #[test]
    fn source_or_target_grant_change_burns_without_changing_default() {
        for changed_alias in ["a", "b"] {
            let (_dir, p) = profiles(Some("a"));
            let receipt = prep(&p);
            fs::write(
                p.codex_accounts_root.join(changed_alias).join("auth.json"),
                auth(changed_alias, 2),
            )
            .unwrap();
            assert!(commit(&p, &receipt.confirmation).is_err());
            assert_eq!(default(&p).as_deref(), Some("a"));
            let q = inspect(&p, &receipt.confirmation).unwrap();
            assert_eq!(q.state, SwitchIntentState::Consumed);
            assert!(q.receipt.is_none());
            assert!(commit(&p, &receipt.confirmation).is_err());
        }
    }

    #[test]
    fn default_appearing_after_preparation_is_not_an_absent_default() {
        let (_dir, p) = profiles(None);
        let receipt = prep(&p);
        Headless::from_paths(&p)
            .unwrap()
            .switch_default("a", false)
            .unwrap();
        assert!(commit(&p, &receipt.confirmation).is_err());
        assert_eq!(default(&p).as_deref(), Some("a"));
        assert_eq!(
            inspect(&p, &receipt.confirmation).unwrap().state,
            SwitchIntentState::Consumed
        );
    }

    #[test]
    fn replaced_home_with_identical_file_is_not_the_prepared_object() {
        let (_dir, p) = profiles(Some("a"));
        let receipt = prep(&p);
        let home = p.codex_accounts_root.join("b");
        let old = p.codex_accounts_root.join("old-b");
        fs::rename(&home, &old).unwrap();
        fs::create_dir(&home).unwrap();
        fs::copy(old.join("auth.json"), home.join("auth.json")).unwrap();
        assert!(commit(&p, &receipt.confirmation).is_err());
        assert_eq!(default(&p).as_deref(), Some("a"));
        assert_eq!(
            inspect(&p, &receipt.confirmation).unwrap().state,
            SwitchIntentState::Consumed
        );
    }

    #[test]
    fn alias_only_same_owner_is_allowed_for_independent_grants() {
        let (_dir, p) = profiles(Some("a"));
        fs::write(
            p.codex_accounts_root.join("b").join("auth.json"),
            auth("a", 2),
        )
        .unwrap();
        let receipt = prep(&p);
        assert_eq!(
            receipt.binding.current.as_ref().unwrap().owner,
            receipt.binding.target.owner
        );
        assert_ne!(
            receipt.binding.current.as_ref().unwrap().home,
            receipt.binding.target.home
        );
        assert!(commit(&p, &receipt.confirmation).unwrap().committed);
        assert_eq!(default(&p).as_deref(), Some("b"));
    }

    #[test]
    fn ticket_is_local_to_the_actual_data_directory_even_after_copy() {
        let (_dir, p) = profiles(Some("a"));
        let receipt = prep(&p);
        let mut copied = p.clone();
        copied.data_dir = p.data_dir.with_file_name("copy");
        fs::create_dir_all(copied.data_dir.join(".loginferry-native-owner")).unwrap();
        fs::copy(
            p.data_dir.join(".loginferry-native-owner/owner-id.v1"),
            copied.data_dir.join(".loginferry-native-owner/owner-id.v1"),
        )
        .unwrap();
        for name in [LOCK, FILE, "headless-default.json"] {
            fs::copy(p.data_dir.join(name), copied.data_dir.join(name)).unwrap();
        }
        assert_eq!(
            inspect(&copied, &receipt.confirmation).unwrap().state,
            SwitchIntentState::Unknown
        );
        assert!(commit(&copied, &receipt.confirmation).is_err());
        assert_eq!(default(&copied).as_deref(), Some("a"));
        assert_eq!(default(&p).as_deref(), Some("a"));
        assert!(commit(&p, &receipt.confirmation).unwrap().committed);
    }

    #[test]
    fn expired_ticket_is_visible_but_cannot_execute() {
        let (_dir, p) = profiles(Some("a"));
        let receipt = prep(&p);
        let path = p.data_dir.join(FILE);
        let mut book = read_book(&path).unwrap().unwrap();
        let ticket = &mut book.current[0];
        ticket.created = now().unwrap() - TTL;
        ticket.receipt.expires_at = ticket.created + TTL;
        persist(&path, &book).unwrap();
        assert_eq!(
            inspect(&p, &receipt.confirmation).unwrap().state,
            SwitchIntentState::Expired
        );
        assert!(commit(&p, &receipt.confirmation).is_err());
        assert_eq!(default(&p).as_deref(), Some("a"));
    }

    #[test]
    fn previous_ticket_is_unknown_after_an_explicit_new_preparation() {
        let (_dir, p) = profiles(Some("a"));
        let old = prep(&p);
        let new = prep(&p);
        assert_ne!(old.confirmation, new.confirmation);
        assert_eq!(
            inspect(&p, &old.confirmation).unwrap().state,
            SwitchIntentState::Unknown
        );
        assert!(commit(&p, &old.confirmation).is_err());
        assert!(commit(&p, &new.confirmation).unwrap().committed);
    }

    #[test]
    fn terminal_receipts_survive_new_preparation_and_provider_root_change() {
        let (_dir, p) = profiles(Some("a"));
        let old = prep(&p);
        let committed = commit(&p, &old.confirmation).unwrap();
        let next = prepare(&p, request("a")).unwrap();
        assert_eq!(
            inspect(&p, &old.confirmation).unwrap().receipt,
            Some(committed.clone())
        );
        assert_eq!(
            inspect(&p, &next.confirmation).unwrap().state,
            SwitchIntentState::Prepared
        );
        assert!(commit(&p, &old.confirmation).is_err());
        let mut other = p.clone();
        other.codex_accounts_root = p.codex_accounts_root.with_file_name("changed-roster");
        // A historical receipt belongs to this actual data owner but does
        // not assert that the old provider home is still active.
        assert_eq!(
            inspect(&other, &old.confirmation).unwrap().receipt,
            Some(committed)
        );
        assert_eq!(
            inspect(&other, &next.confirmation).unwrap().state,
            SwitchIntentState::Unknown
        );
        assert!(commit(&other, &next.confirmation).is_err());
        assert_eq!(
            inspect(&p, &next.confirmation).unwrap().state,
            SwitchIntentState::Prepared
        );
        assert!(commit(&p, &next.confirmation).unwrap().committed);
    }

    #[test]
    fn consumed_uncertain_receipt_survives_next_explicit_prepare() {
        let (_dir, p) = profiles(Some("a"));
        let old = prep(&p);
        fs::write(
            p.codex_accounts_root.join("b").join("auth.json"),
            auth("b", 2),
        )
        .unwrap();
        assert!(commit(&p, &old.confirmation).is_err());
        let next = prep(&p);
        assert_eq!(
            inspect(&p, &old.confirmation).unwrap().state,
            SwitchIntentState::Consumed
        );
        assert!(inspect(&p, &old.confirmation).unwrap().receipt.is_none());
        assert!(commit(&p, &old.confirmation).is_err());
        assert!(commit(&p, &next.confirmation).unwrap().committed);
    }

    #[test]
    fn changing_execution_fingerprint_does_not_erase_historical_receipt() {
        let (_dir, p) = profiles(Some("a"));
        let old = prep(&p);
        commit(&p, &old.confirmation).unwrap();
        let path = p.data_dir.join(FILE);
        let mut book = read_book(&path).unwrap().unwrap();
        let ticket = &mut book.current[0];
        // Synthetic prior executable/boot/configuration fingerprint; the
        // history owner remains the real same data directory and principal.
        let prior = "f".repeat(64);
        assert_ne!(prior, ticket.frozen.binding.context_id);
        ticket.frozen.binding.context_id.clone_from(&prior);
        ticket.receipt.binding.context_id = prior;
        persist(&path, &book).unwrap();
        let inspected = inspect(&p, &old.confirmation).unwrap();
        assert_eq!(inspected.state, SwitchIntentState::Committed);
        assert!(inspected.receipt.unwrap().committed);
        assert!(commit(&p, &old.confirmation).is_err());
    }

    #[test]
    fn corrupt_ledger_is_not_destroyed_by_a_new_preview() {
        let (_dir, p) = profiles(Some("a"));
        let old = prep(&p);
        let path = p.data_dir.join(FILE);
        let corrupt = b"synthetic corrupt receipt evidence";
        fs::write(&path, corrupt).unwrap();
        assert!(prepare(&p, request("b")).is_err());
        assert!(inspect(&p, &old.confirmation).is_err());
        assert_eq!(fs::read(path).unwrap(), corrupt);
        assert_eq!(default(&p).as_deref(), Some("a"));
    }

    #[test]
    fn per_scope_preparations_and_bounded_history_are_independent() {
        let (_dir, p) = profiles(Some("a"));
        let old = prep(&p);
        let mut book = read_book(&p.data_dir.join(FILE)).unwrap().unwrap();
        let original = book.current[0].clone();
        let mut desktop = original.clone();
        desktop.receipt.confirmation = "d".repeat(48);
        let binding = &mut desktop.frozen.binding;
        binding.request.scope = SwitchScope::Desktop;
        binding.effective_backend = Some(StateBackend::Json);
        binding.effective_source_owner = Some(binding.current.as_ref().unwrap().owner.clone());
        binding.current.as_mut().unwrap().home = binding.target.home.clone();
        desktop.receipt.binding = binding.clone();
        desktop.receipt.result.scope = Some(SwitchScope::Desktop);
        desktop.receipt.result.state_backend = Some(StateBackend::Json);
        book.new_ticket(desktop.clone());
        assert!(book.valid());
        assert_eq!(book.current.len(), 2);
        for n in 0..=HISTORY_LIMIT {
            let headless = book
                .current
                .iter_mut()
                .find(|value| value.frozen.binding.request.scope == SwitchScope::HeadlessDefault)
                .unwrap();
            headless.state = SwitchIntentState::Consumed;
            let mut next = original.clone();
            next.receipt.confirmation = format!("{:048x}", n + 1);
            book.new_ticket(next);
            assert!(book.valid());
        }
        assert_eq!(book.history.len(), HISTORY_LIMIT);
        assert!(!book
            .history
            .iter()
            .any(|r| r.receipt.confirmation == old.confirmation));
        assert!(book
            .current
            .iter()
            .any(|value| value.receipt == desktop.receipt));
    }

    #[test]
    fn concurrent_commit_never_executes_a_ticket_twice() {
        let (_dir, p) = profiles(Some("a"));
        let id = prep(&p).confirmation;
        let barrier = Arc::new(Barrier::new(2));
        let outcomes = thread::scope(|s| {
            let workers: Vec<_> = (0..2)
                .map(|_| {
                    let barrier = barrier.clone();
                    let p = &p;
                    let id = &id;
                    s.spawn(move || {
                        barrier.wait();
                        commit(p, id).is_ok_and(|r| r.committed)
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(outcomes.iter().filter(|ok| **ok).count(), 1);
        assert_eq!(default(&p).as_deref(), Some("b"));
        assert_eq!(
            inspect(&p, &id).unwrap().state,
            SwitchIntentState::Committed
        );
    }
}
