//! Single-use AGY switch intent. The provider's existing guarded switch is
//! still the only writer. A burned ticket is never permission to resubmit.
use crate::{
    agy,
    app::{
        batch_switch,
        intent_ledger::{self, add, new_confirmation, now, IntentReceipt, TTL},
    },
    native_lock::object_fingerprint,
    paths::Paths,
    vault::{resolved_root, OperationLock},
    CoreError,
};
use acct_protocol::{
    valid_agy_switch_intent_binding, valid_agy_switch_intent_history_receipt,
    valid_agy_switch_intent_request, valid_switch_confirmation, AgyIntentLayout,
    AgyIntentProcessPlan, AgyIntentSourcePresence, AgySwitchIntentAccount, AgySwitchIntentBinding,
    AgySwitchIntentInspection, AgySwitchIntentReceipt, AgySwitchIntentRequest, SwitchData,
    SwitchIntentState,
};
use sha2::{Digest, Sha256};

const FILE: &str = "agy-switch-intent.v1.json";
const LOCK: &str = "agy-switch-intent.lock";

fn changed() -> CoreError {
    CoreError::blocked("The AGY switch intent changed or cannot be confirmed; inspect the current state and prepare a new selection")
}

type Frozen = intent_ledger::Frozen<AgySwitchIntentBinding>;
type Ticket = intent_ledger::Ticket<AgySwitchIntentBinding, AgySwitchIntentReceipt>;
type Book = intent_ledger::Book<AgySwitchIntentBinding, AgySwitchIntentReceipt>;

impl IntentReceipt<AgySwitchIntentBinding> for AgySwitchIntentReceipt {
    const MAX_CURRENT: usize = 1;
    fn scope(_: &AgySwitchIntentBinding) -> u8 {
        0
    }
    fn binding(&self) -> &AgySwitchIntentBinding {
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
        valid_agy_switch_intent_history_receipt(self)
    }
}

/// Stable location of a historical receipt, not permission to execute again.
/// A normal reboot, executable update or a later change of provider home
/// cannot erase a recorded outcome belonging to this actual data owner.
fn history_context(paths: &Paths, create_owner: bool) -> Result<String, CoreError> {
    intent_ledger::history_context(
        paths,
        create_owner,
        b"LoginFerry.agy-switch-intent.history.v1\0",
    )
}

fn context(paths: &Paths) -> Result<String, CoreError> {
    let mut hash = Sha256::new();
    hash.update(b"LoginFerry.agy-switch-intent.context.v1\0");
    add(&mut hash, history_context(paths, false)?.as_bytes());
    add(&mut hash, &batch_switch::machine()?);
    add(&mut hash, &crate::app::intent_context::boot_generation()?);
    add(&mut hash, env!("CARGO_PKG_VERSION").as_bytes());
    add(&mut hash, &crate::app::switch_intent::executable_digest()?);
    let home = resolved_root(&paths.gemini_dir())?;
    add(&mut hash, home.as_os_str().as_encoded_bytes());
    // Bind the actual user profile object independently of the mutable
    // .gemini directory: a first login may legitimately create that directory.
    add(
        &mut hash,
        &object_fingerprint(home.parent().ok_or_else(changed)?)?,
    );
    match &paths.agy_app_storage {
        Some(path) => {
            hash.update([1]);
            add(
                &mut hash,
                resolved_root(path)?.as_os_str().as_encoded_bytes(),
            );
        }
        None => hash.update([0]),
    }
    Ok(format!("{:x}", hash.finalize()))
}

/// Private native location evidence read under the provider resource lock.
/// Existing physical objects or an explicit absence with the actual nearest
/// existing ancestor; native file contents are bound separately by provider.
fn location_generation(paths: &Paths) -> Result<Vec<u8>, CoreError> {
    let mut hash = Sha256::new();
    hash.update(b"LoginFerry.agy-switch-intent.location.v1\0");
    let mut roots = vec![paths.gemini_dir()];
    if let Some(parent) = paths.agy_app_storage.as_ref().and_then(|p| p.parent()) {
        roots.push(parent.to_owned());
    }
    for root in roots {
        let root = resolved_root(&root)?;
        add(&mut hash, root.as_os_str().as_encoded_bytes());
        for path in root.ancestors() {
            match std::fs::symlink_metadata(path) {
                Ok(_) => {
                    hash.update([1]);
                    add(&mut hash, path.as_os_str().as_encoded_bytes());
                    add(&mut hash, &object_fingerprint(path)?);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => hash.update([0]),
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(hash.finalize().to_vec())
}

pub(crate) struct Check<'a> {
    pub(crate) request: &'a AgySwitchIntentRequest,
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
        current: Option<AgySwitchIntentAccount>,
        target: AgySwitchIntentAccount,
        layout: AgyIntentLayout,
        sources: Vec<AgyIntentSourcePresence>,
        processes: AgyIntentProcessPlan,
        versions: &[Option<&[u8]>],
    ) -> Result<(), CoreError> {
        if self.found.is_some()
            || versions.is_empty()
            || self
                .paths
                .is_some_and(|paths| context(paths).as_ref().ok() != Some(&self.context_id))
        {
            return Err(changed());
        }
        let binding = AgySwitchIntentBinding {
            request: self.request.clone(),
            current,
            target,
            layout,
            sources,
            processes,
            shared_home: match self.paths {
                Some(paths) => resolved_root(&paths.gemini_dir())?
                    .to_string_lossy()
                    .into_owned(),
                None => "synthetic-gemini-home".into(),
            },
            context_id: self.context_id.clone(),
        };
        if !valid_agy_switch_intent_binding(&binding) {
            return Err(changed());
        }
        let location = self.paths.map(location_generation).transpose()?;
        let mut native_versions = versions.to_vec();
        native_versions.push(location.as_deref());
        let versions = intent_ledger::version_digests(
            b"LoginFerry.agy-switch-intent.version.v1\0",
            &native_versions,
        );
        let frozen = Frozen { binding, versions };
        if self.expected.as_ref().is_some_and(|old| old != &frozen) {
            return Err(changed());
        }
        self.found = Some(frozen);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn test_prepare(request: &'a AgySwitchIntentRequest) -> Self {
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
    agy::switch_intent(paths, check)
}

fn read_book(path: &std::path::Path) -> Result<Option<Book>, CoreError> {
    intent_ledger::read_book(path, "AGY switch intent ledger")
}
fn persist(path: &std::path::Path, book: &Book) -> Result<(), CoreError> {
    intent_ledger::persist(path, book)
}

pub fn prepare(
    paths: &Paths,
    request: AgySwitchIntentRequest,
) -> Result<AgySwitchIntentReceipt, CoreError> {
    prepare_with(paths, request, switch)
}

fn prepare_with(
    paths: &Paths,
    request: AgySwitchIntentRequest,
    execute: impl FnOnce(&Paths, &mut Check<'_>) -> Result<SwitchData, CoreError>,
) -> Result<AgySwitchIntentReceipt, CoreError> {
    if !valid_agy_switch_intent_request(&request) {
        return Err(CoreError::InvalidArgs(
            "Invalid AGY switch intent options".into(),
        ));
    }
    let _lock = OperationLock::at(&paths.data_dir, LOCK)?;
    let path = paths.data_dir.join(FILE);
    // Never overwrite malformed durable evidence to manufacture a new preview.
    let mut book = read_book(&path)?.unwrap_or_default();
    let history_context = history_context(paths, true)?;
    let context_id = context(paths)?;
    let mut check = Check {
        request: &request,
        paths: Some(paths),
        context_id,
        expected: None,
        found: None,
    };
    let result = execute(paths, &mut check)?;
    let frozen = check.found.ok_or_else(changed)?;
    if context(paths)? != frozen.binding.context_id {
        return Err(changed());
    }
    let confirmation = new_confirmation()?;
    let created = now()?;
    let receipt = AgySwitchIntentReceipt {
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

pub fn commit(paths: &Paths, id: &str) -> Result<AgySwitchIntentReceipt, CoreError> {
    commit_with(paths, id, switch)
}

fn commit_with(
    paths: &Paths,
    id: &str,
    execute: impl FnOnce(&Paths, &mut Check<'_>) -> Result<SwitchData, CoreError>,
) -> Result<AgySwitchIntentReceipt, CoreError> {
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
    if !valid_agy_switch_intent_binding(binding)
        || !ticket.fresh(now()?)
        || context(paths)? != binding.context_id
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
    let result = execute(paths, &mut check)?;
    let ticket = &mut book.current[index];
    if check.found.as_ref() != Some(&ticket.frozen)
        || context(paths)? != ticket.frozen.binding.context_id
    {
        return Err(CoreError::CommandFailed("The AGY switch may have been applied; inspect the current device state before another operation".into()));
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

pub fn inspect(paths: &Paths, id: &str) -> Result<AgySwitchIntentInspection, CoreError> {
    if !valid_switch_confirmation(id) {
        return Err(changed());
    }
    let unknown = || AgySwitchIntentInspection {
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
    let terminal = |state, receipt| AgySwitchIntentInspection {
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
    if !valid_agy_switch_intent_binding(&ticket.frozen.binding)
        || context(paths).as_ref().ok() != Some(&ticket.frozen.binding.context_id)
    {
        return Ok(unknown());
    }
    let state = if !ticket.fresh(now()?) {
        SwitchIntentState::Expired
    } else {
        SwitchIntentState::Prepared
    };
    let receipt = (state == SwitchIntentState::Prepared).then_some(ticket.receipt);
    Ok(AgySwitchIntentInspection {
        confirmation: id.into(),
        state,
        receipt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use acct_protocol::{
        AccountProvider, AgyCredentialSource, AgyIntentAuthMethod, AgyIntentLicense, AgyIntentRoute,
    };
    use std::{
        fs,
        sync::atomic::{AtomicUsize, Ordering},
    };

    const SLOT: &str = "00000000-0000-4000-8000-000000000001";
    fn fixture() -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let paths = Paths::from_dirs(dir.path().to_owned(), dir.path().join("data"), None, None);
        fs::create_dir_all(paths.gemini_dir()).unwrap();
        (dir, paths)
    }

    fn request() -> AgySwitchIntentRequest {
        AgySwitchIntentRequest {
            target_alias: "gcp".into(),
            credential_id: SLOT.into(),
            force_stop_external: false,
            reload_desktop_servers: false,
            apply_saved: false,
        }
    }
    fn run_review(
        paths: &Paths,
        check: &mut Check<'_>,
        applied: &AtomicUsize,
    ) -> Result<SwitchData, CoreError> {
        let raw = fs::read(paths.gemini_dir().join("synthetic-source"))?;
        #[cfg(windows)]
        let (layout, labels) = (
            AgyIntentLayout::WindowsFileOnly,
            vec![
                AgyCredentialSource::UnifiedCli,
                AgyCredentialSource::UnifiedDesktop,
            ],
        );
        #[cfg(unix)]
        let (layout, labels) = (
            AgyIntentLayout::LinuxLegacy,
            vec![
                AgyCredentialSource::LegacyCli,
                AgyCredentialSource::LegacyDesktop,
                AgyCredentialSource::UnifiedCli,
                AgyCredentialSource::UnifiedDesktop,
            ],
        );
        let sources = labels
            .into_iter()
            .map(|source| AgyIntentSourcePresence {
                present: false,
                source,
            })
            .collect();
        check.observe(
            None,
            AgySwitchIntentAccount {
                alias: check.request.target_alias.clone(),
                credential_id: Some(SLOT.into()),
                owner: "c".repeat(64),
                email: Some("fixture@example.invalid".into()),
                saved: true,
                reauth_pending: false,
                route: AgyIntentRoute {
                    method: AgyIntentAuthMethod::Gcp,
                    project_id: Some("synthetic-proj".into()),
                    location: Some("eu".into()),
                    license: AgyIntentLicense::Unknown,
                },
            },
            layout,
            sources,
            AgyIntentProcessPlan::default(),
            &[Some(&raw)],
        )?;
        if !check.dry_run() {
            applied.fetch_add(1, Ordering::SeqCst);
        }
        Ok(SwitchData {
            provider: AccountProvider::Agy,
            dry_run: check.dry_run(),
            target_alias: check.request.target_alias.clone(),
            scope: None,
            state_backend: None,
            actions: vec![],
            rollback_available: true,
            sessions: vec![],
        })
    }

    #[test]
    fn one_use_ledger_retains_terminal_receipt_without_executing_again() {
        let (_d, p) = fixture();
        fs::write(p.gemini_dir().join("synthetic-source"), b"v1").unwrap();
        let applied = AtomicUsize::new(0);
        let first = prepare_with(&p, request(), |p, c| run_review(p, c, &applied)).unwrap();
        assert_eq!(applied.load(Ordering::SeqCst), 0);
        assert_eq!(
            inspect(&p, &first.confirmation).unwrap().receipt,
            Some(first.clone())
        );
        let committed =
            commit_with(&p, &first.confirmation, |p, c| run_review(p, c, &applied)).unwrap();
        assert!(committed.committed);
        assert_eq!(committed.binding, first.binding);
        assert!(commit_with(&p, &first.confirmation, |_, _| panic!("replayed")).is_err());
        let _next = prepare_with(&p, request(), |p, c| run_review(p, c, &applied)).unwrap();
        assert_eq!(
            inspect(&p, &first.confirmation).unwrap().receipt,
            Some(committed)
        );
        assert_eq!(applied.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn changed_native_source_or_physical_root_burns_without_dispatching() {
        for change_home in [false, true] {
            let (_d, p) = fixture();
            let source = p.gemini_dir().join("synthetic-source");
            fs::write(&source, b"v1").unwrap();
            let applied = AtomicUsize::new(0);
            let first = prepare_with(&p, request(), |p, c| run_review(p, c, &applied)).unwrap();
            if change_home {
                fs::rename(p.gemini_dir(), p.gemini_dir().with_file_name("old-gemini")).unwrap();
                fs::create_dir(p.gemini_dir()).unwrap();
                fs::write(source, b"v1").unwrap();
            } else {
                fs::write(source, b"v2").unwrap();
            }
            assert!(
                commit_with(&p, &first.confirmation, |p, c| run_review(p, c, &applied)).is_err()
            );
            assert_eq!(
                inspect(&p, &first.confirmation).unwrap().state,
                SwitchIntentState::Consumed
            );
            assert_eq!(applied.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn uncertain_apply_is_consumed_and_never_replayed() {
        let (_d, p) = fixture();
        fs::write(p.gemini_dir().join("synthetic-source"), b"v1").unwrap();
        let applied = AtomicUsize::new(0);
        let first = prepare_with(&p, request(), |p, c| run_review(p, c, &applied)).unwrap();
        assert!(commit_with(&p, &first.confirmation, |p, c| {
            let _ = run_review(p, c, &applied)?;
            Err(CoreError::CommandFailed(
                "synthetic response lost after write".into(),
            ))
        })
        .is_err());
        assert_eq!(
            inspect(&p, &first.confirmation).unwrap().state,
            SwitchIntentState::Consumed
        );
        assert!(commit_with(&p, &first.confirmation, |_, _| panic!("replayed")).is_err());
        assert_eq!(applied.load(Ordering::SeqCst), 1);
    }

    #[cfg(windows)]
    #[test]
    fn historical_file_only_receipts_preserved_but_old_prepared_never_dispatches() {
        let (_d, p) = fixture();
        fs::write(p.gemini_dir().join("synthetic-source"), b"v1").unwrap();
        let applied = AtomicUsize::new(0);
        let first = prepare_with(&p, request(), |p, c| run_review(p, c, &applied)).unwrap();
        commit_with(&p, &first.confirmation, |p, c| run_review(p, c, &applied)).unwrap();
        let old_prepared = prepare_with(&p, request(), |p, c| run_review(p, c, &applied)).unwrap();
        let path = p.data_dir.join(FILE);
        let mut book = read_book(&path).unwrap().unwrap();
        let legacy_source = AgyIntentSourcePresence {
            source: AgyCredentialSource::CredentialManager,
            present: true,
        };
        let archived = book
            .history
            .iter_mut()
            .find(|h| h.receipt.confirmation == first.confirmation)
            .unwrap();
        archived.receipt.binding.sources.push(legacy_source.clone());
        let old_committed = archived.receipt.clone();
        let ticket = book
            .current
            .iter_mut()
            .find(|t| t.receipt.confirmation == old_prepared.confirmation)
            .unwrap();
        ticket.receipt.binding.sources.push(legacy_source.clone());
        ticket.frozen.binding.sources.push(legacy_source);
        persist(&path, &book).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert_eq!(
            inspect(&p, &first.confirmation).unwrap().receipt,
            Some(old_committed)
        );
        assert_eq!(
            inspect(&p, &old_prepared.confirmation).unwrap().state,
            SwitchIntentState::Unknown
        );
        assert!(commit_with(&p, &old_prepared.confirmation, |_, _| panic!(
            "old confirmation dispatched"
        ))
        .is_err());
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(applied.load(Ordering::SeqCst), 1);
        let fresh = prepare_with(&p, request(), |p, c| run_review(p, c, &applied)).unwrap();
        assert_eq!(fresh.binding.sources.len(), 2);
    }

    #[test]
    fn unknown_receipt_is_read_only() {
        let (_d, p) = fixture();
        assert_eq!(
            inspect(&p, &"b".repeat(48)).unwrap().state,
            SwitchIntentState::Unknown
        );
        assert!(!p.data_dir.exists());
    }
}
