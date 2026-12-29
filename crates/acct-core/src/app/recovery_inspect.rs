//! Advisory recovery evidence. Do not open/decode transaction journals or
//! native credential files. The existing explicitly requested recovery
//! command must still revalidate its original native resources before writing.
use crate::{
    agy,
    native_lock::{
        inspect_scope, marker_version, NativeFenceObservation, NativeLockSet, NativeResource,
    },
    paths::Paths,
    vault::{check_file, reject_reparse_or_symlink},
    CoreError,
};
use acct_protocol::{
    AccountProvider, RecoveryAdvice as Advice, RecoveryApplyReceipt, RecoveryInspection,
    RecoveryReason as Reason, RecoveryScope as Scope, RecoverySource, RecoverySourceKind as Kind,
    RecoveryState as State,
};
use sha2::{Digest, Sha256};
use std::{fs, io, path::Path};

const MAX_HOMES: usize = 512;

fn source(
    scope: Scope,
    kind: Kind,
    state: State,
    reason: Reason,
    advice: Advice,
    count: Option<u32>,
) -> RecoverySource {
    RecoverySource {
        scope,
        kind,
        state,
        reason,
        advice,
        marker_count: count,
    }
}
fn clear(scope: Scope, kind: Kind) -> RecoverySource {
    source(
        scope,
        kind,
        State::Clear,
        Reason::Absent,
        Advice::None,
        Some(0),
    )
}
fn unavailable(scope: Scope, kind: Kind) -> RecoverySource {
    source(
        scope,
        kind,
        State::Unknown,
        Reason::Unreadable,
        Advice::InspectEvidence,
        None,
    )
}

pub fn unknown(provider: AccountProvider) -> RecoveryInspection {
    let mut sources = vec![
        unavailable(Scope::Shared, Kind::TransactionJournal),
        unavailable(Scope::Shared, Kind::NativeFence),
    ];
    if provider == AccountProvider::Agy {
        sources.extend([
            unavailable(Scope::Isolated, Kind::IsolatedRun),
            unavailable(Scope::Isolated, Kind::IsolatedHandoff),
        ]);
    }
    RecoveryInspection {
        provider,
        sources,
        review_binding: None,
    }
}

/// No content read. A regular, non-link marker is evidence of its presence
/// only; its phase, contents and whether a recovery will succeed are unknown.
fn marker(path: &Path) -> Result<bool, CoreError> {
    reject_reparse_or_symlink(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {
            check_file(path)?;
            Ok(true)
        }
        Ok(_) => Err(CoreError::blocked(
            "Recovery evidence is not a regular file",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn journal(paths: &Paths, provider: AccountProvider) -> RecoverySource {
    let observed = match provider {
        AccountProvider::Codex => {
            let correct = if cfg!(windows) {
                "pending.dpapi"
            } else {
                "pending.json"
            };
            let wrong = if cfg!(windows) {
                "pending.json"
            } else {
                "pending.dpapi"
            };
            marker(&paths.data_dir.join(correct)).and_then(|present| {
                marker(&paths.data_dir.join(wrong)).map(|wrong| (present, wrong))
            })
        }
        AccountProvider::Agy => {
            marker(&paths.data_dir.join(agy::TX_FILE)).map(|present| (present, false))
        }
    };
    match observed {
        Ok((present, true)) => source(
            Scope::Shared,
            Kind::TransactionJournal,
            State::Unknown,
            Reason::WrongPlatform,
            Advice::UseOriginalContext,
            Some(u32::from(present) + 1),
        ),
        Ok((true, false)) => source(
            Scope::Shared,
            Kind::TransactionJournal,
            State::Pending,
            Reason::MarkerPresent,
            Advice::ReviewTransaction,
            Some(1),
        ),
        Ok((false, false)) => clear(Scope::Shared, Kind::TransactionJournal),
        Err(_) => unavailable(Scope::Shared, Kind::TransactionJournal),
    }
}

fn codex_fence(paths: &Paths) -> NativeFenceObservation {
    let Some(fixture) = paths.codex_accounts_root.parent() else {
        return NativeFenceObservation::Unavailable;
    };
    match NativeResource::directory(&paths.codex_desktop_home) {
        Ok(home) => inspect_scope(&paths.data_dir, fixture, &[home]),
        Err(_) => NativeFenceObservation::Unavailable,
    }
}

fn native_fence(paths: &Paths, provider: AccountProvider) -> (RecoverySource, Option<[u8; 32]>) {
    let observed = match provider {
        AccountProvider::Codex => codex_fence(paths),
        AccountProvider::Agy => agy::slots::inspect_transaction_scope(paths),
    };
    let generation = match observed {
        NativeFenceObservation::Owned { generation, .. } => generation,
        _ => None,
    };
    let source = match observed {
        NativeFenceObservation::Clear => clear(Scope::Shared, Kind::NativeFence),
        NativeFenceObservation::Owned { present, total, .. } if present == total => source(
            Scope::Shared,
            Kind::NativeFence,
            State::Pending,
            Reason::OwnedFence,
            Advice::ReviewTransaction,
            Some(present),
        ),
        NativeFenceObservation::Owned { present, .. } => source(
            Scope::Shared,
            Kind::NativeFence,
            State::Pending,
            Reason::PartialFence,
            Advice::InspectEvidence,
            Some(present),
        ),
        NativeFenceObservation::Foreign => source(
            Scope::Shared,
            Kind::NativeFence,
            State::Pending,
            Reason::ForeignFence,
            Advice::UseOriginalContext,
            None,
        ),
        NativeFenceObservation::ScopeMismatch => source(
            Scope::Shared,
            Kind::NativeFence,
            State::Unknown,
            Reason::ScopeMismatch,
            Advice::UseOriginalContext,
            None,
        ),
        NativeFenceObservation::Busy => source(
            Scope::Shared,
            Kind::NativeFence,
            State::Unknown,
            Reason::Busy,
            Advice::WaitAndRead,
            None,
        ),
        NativeFenceObservation::Unavailable => unavailable(Scope::Shared, Kind::NativeFence),
    };
    (source, generation)
}

fn isolated_markers(paths: &Paths) -> [RecoverySource; 2] {
    fn count(paths: &Paths) -> Result<(u32, u32), CoreError> {
        let root = paths.agy_homes_dir();
        reject_reparse_or_symlink(&root)?;
        let entries = match fs::read_dir(&root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok((0, 0)),
            Err(error) => return Err(error.into()),
        };
        let mut run = 0;
        let mut handoff = 0;
        // No recursion, no provider process, no vault/credential read. Bound
        // even a malformed directory so a periodic check stays responsive.
        for (index, entry) in entries.enumerate() {
            if index >= MAX_HOMES {
                return Err(CoreError::blocked(
                    "Isolated recovery inventory exceeds the inspection bound",
                ));
            }
            let entry = entry?;
            let path = entry.path();
            reject_reparse_or_symlink(&path)?;
            if entry.file_type()?.is_dir() {
                run += u32::from(marker(&path.join(".acct-run-pending"))?);
                handoff += u32::from(marker(&path.join(".acct-handoff-pending"))?);
            }
        }
        Ok((run, handoff))
    }
    fn report(kind: Kind, count: u32, advice: Advice) -> RecoverySource {
        if count == 0 {
            clear(Scope::Isolated, kind)
        } else {
            source(
                Scope::Isolated,
                kind,
                State::Pending,
                Reason::MarkerPresent,
                advice,
                Some(count),
            )
        }
    }
    match count(paths) {
        Ok((run, handoff)) => [
            report(Kind::IsolatedRun, run, Advice::RecoverStoppedRun),
            report(Kind::IsolatedHandoff, handoff, Advice::ReviewHandoff),
        ],
        Err(_) => [
            unavailable(Scope::Isolated, Kind::IsolatedRun),
            unavailable(Scope::Isolated, Kind::IsolatedHandoff),
        ],
    }
}

fn journal_version(data: &Path, provider: AccountProvider) -> Result<Option<[u8; 32]>, CoreError> {
    match provider {
        AccountProvider::Codex => {
            let (correct, wrong) = if cfg!(windows) {
                ("pending.dpapi", "pending.json")
            } else {
                ("pending.json", "pending.dpapi")
            };
            if marker_version(&data.join(wrong))?.is_some() {
                return Err(CoreError::RecoveryRequired(
                    "The transaction journal belongs to another platform; preserve it".into(),
                ));
            }
            marker_version(&data.join(correct))
        }
        AccountProvider::Agy => marker_version(&data.join(agy::TX_FILE)),
    }
}

fn binding(
    provider: AccountProvider,
    native_generation: [u8; 32],
    journal: Option<[u8; 32]>,
) -> Result<String, CoreError> {
    Ok(binding_digest(
        provider,
        native_generation,
        journal,
        crate::app::batch_switch::machine()?,
        crate::app::intent_context::boot_generation()?,
        &crate::app::batch_switch::principal()?,
        crate::app::switch_intent::executable_digest()?,
    ))
}

fn binding_digest(
    provider: AccountProvider,
    native_generation: [u8; 32],
    journal: Option<[u8; 32]>,
    machine: [u8; 32],
    boot: [u8; 32],
    principal: &[u8],
    executable: [u8; 32],
) -> String {
    let mut digest = Sha256::new();
    digest.update(b"LoginFerry.recovery-review.v2\0");
    digest.update(match provider {
        AccountProvider::Codex => b"codex".as_slice(),
        AccountProvider::Agy => b"agy".as_slice(),
    });
    digest.update(machine);
    digest.update(boot);
    digest.update((principal.len() as u64).to_be_bytes());
    digest.update(principal);
    digest.update(executable);
    digest.update(native_generation);
    match journal {
        Some(version) => {
            digest.update([1]);
            digest.update(version);
        }
        None => digest.update([0]),
    }
    format!("{:x}", digest.finalize())
}

/// Used while the exact original native resource locks are held. A reviewed
/// marker is a version of the original managed transaction, not permission
/// to rewrite arbitrary credentials or bypass the provider's recovery checks.
pub(crate) fn review_binding_for_native(
    data: &Path,
    provider: AccountProvider,
    native: &NativeLockSet,
) -> Result<String, CoreError> {
    let generation = native.review_scope_generation()?.ok_or_else(|| {
        CoreError::blocked(
            "The complete original native transaction fence is unavailable; inspect recovery again",
        )
    })?;
    binding(provider, generation, journal_version(data, provider)?)
}

pub(crate) fn verify_review_binding(
    data: &Path,
    provider: AccountProvider,
    native: &NativeLockSet,
    expected: &str,
) -> Result<(), CoreError> {
    if !acct_protocol::valid_recovery_review_binding(expected)
        || review_binding_for_native(data, provider, native)
            .as_deref()
            .ok()
            != Some(expected)
    {
        return Err(CoreError::blocked("The reviewed recovery marker generation or device context changed. Inspect the original device again; no recovery was executed"));
    }
    Ok(())
}

pub fn apply(
    paths: &Paths,
    provider: AccountProvider,
    expected: &str,
) -> Result<RecoveryApplyReceipt, CoreError> {
    if !acct_protocol::valid_recovery_review_binding(expected) {
        return Err(CoreError::InvalidArgs(
            "Invalid recovery review binding".into(),
        ));
    }
    let result = match provider {
        AccountProvider::Codex => {
            crate::codex::service::Service::from_paths(paths)?.recover_reviewed(expected)?
        }
        AccountProvider::Agy => agy::recover_reviewed(paths, expected)?,
    };
    let receipt = RecoveryApplyReceipt {
        review_binding: expected.into(),
        result,
    };
    if !acct_protocol::valid_recovery_apply_receipt(&receipt, provider, expected) {
        // The provider may already have recovered. Do not manufacture a
        // success or authorize a retry when its outcome is not confirmed.
        return Err(CoreError::CommandFailed("The recovery result could not be confirmed; inspect the original device before another action".into()));
    }
    Ok(receipt)
}

pub fn inspect(paths: &Paths, provider: AccountProvider) -> RecoveryInspection {
    let (fence, native_generation) = native_fence(paths, provider);
    let mut journal = journal(paths, provider);
    // A journal without a matching fence at this exact scope cannot be
    // distinguished from an older journal or a modern transaction fenced
    // at another home. Never authorize recovery from this observation.
    // The original context/transaction must be verified independently.
    if journal.state == State::Pending && fence.state == State::Clear {
        journal.reason = Reason::LegacyUnfenced;
        journal.advice = Advice::UseOriginalContext;
    }
    // Only a complete owned original scope and matching observed journal
    // presence produce an apply binding. A first-ever writer may race an
    // advisory read; apply must recheck the entire generation under its
    // exclusive provider locks. No token file/journal contents are read.
    let review_binding = native_generation.and_then(|generation| {
        let version = journal_version(&paths.data_dir, provider).ok()?;
        if journal.state == State::Unknown || (journal.state == State::Pending) != version.is_some()
        {
            return None;
        }
        binding(provider, generation, version).ok()
    });
    let mut sources = vec![journal, fence];
    if provider == AccountProvider::Agy {
        sources.extend(isolated_markers(paths));
    }
    RecoveryInspection {
        provider,
        sources,
        review_binding,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_lock::{NativeLockSet, NativeResource};

    fn fixture() -> (tempfile::TempDir, Paths) {
        let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let profile = root.path().join("profile");
        fs::create_dir(&profile).unwrap();
        let paths = Paths::from_dirs(profile, root.path().join("data"), None, None);
        (root, paths)
    }

    fn item(value: &RecoveryInspection, kind: Kind) -> &RecoverySource {
        value.sources.iter().find(|s| s.kind == kind).unwrap()
    }

    #[test]
    fn metadata_inspection_of_empty_profile_creates_nothing() {
        let (_root, paths) = fixture();
        let profile = paths.codex_accounts_root.parent().unwrap();
        for provider in [AccountProvider::Codex, AccountProvider::Agy] {
            let value = inspect(&paths, provider);
            assert!(acct_protocol::valid_recovery_inspection(&value));
            assert_eq!(value.shared_state(), State::Clear);
            assert!(!value.can_review_shared_recovery());
            assert!(value.sources.iter().all(|s| s.state == State::Clear));
        }
        assert!(!paths.data_dir.exists());
        assert_eq!(fs::read_dir(profile).unwrap().count(), 0);
    }

    #[test]
    fn opaque_journal_is_never_decoded_and_does_not_contaminate_other_provider() {
        for provider in [AccountProvider::Codex, AccountProvider::Agy] {
            let (_root, paths) = fixture();
            fs::create_dir(&paths.data_dir).unwrap();
            let path = paths.data_dir.join(match provider {
                AccountProvider::Codex if cfg!(windows) => "pending.dpapi",
                AccountProvider::Codex => "pending.json",
                AccountProvider::Agy => agy::TX_FILE,
            });
            let opaque = b"\x00not a valid journal synthetic-private-canary\xff";
            fs::write(&path, opaque).unwrap();
            let value = inspect(&paths, provider);
            assert_eq!(value.shared_state(), State::Pending);
            assert_eq!(
                item(&value, Kind::TransactionJournal).reason,
                Reason::LegacyUnfenced
            );
            assert!(!value.can_review_shared_recovery());
            assert_eq!(item(&value, Kind::TransactionJournal).marker_count, Some(1));
            assert!(acct_protocol::valid_recovery_inspection(&value));
            assert!(!serde_json::to_string(&value)
                .unwrap()
                .contains("synthetic-private-canary"));
            assert_eq!(fs::read(path).unwrap(), opaque);
            let other = if provider == AccountProvider::Codex {
                AccountProvider::Agy
            } else {
                AccountProvider::Codex
            };
            assert_eq!(inspect(&paths, other).shared_state(), State::Clear);
        }
    }

    #[test]
    fn wrong_platform_and_nonregular_journal_are_unknown_not_clear() {
        let (_root, paths) = fixture();
        fs::create_dir_all(&paths.data_dir).unwrap();
        let wrong = paths.data_dir.join(if cfg!(windows) {
            "pending.json"
        } else {
            "pending.dpapi"
        });
        fs::write(&wrong, b"opaque").unwrap();
        let value = inspect(&paths, AccountProvider::Codex);
        assert_eq!(value.shared_state(), State::Unknown);
        assert_eq!(
            item(&value, Kind::TransactionJournal).reason,
            Reason::WrongPlatform
        );
        assert!(!value.can_review_shared_recovery());
        fs::create_dir(paths.data_dir.join(agy::TX_FILE)).unwrap();
        let agy = inspect(&paths, AccountProvider::Agy);
        assert_eq!(agy.shared_state(), State::Unknown);
        assert_eq!(
            item(&agy, Kind::TransactionJournal).reason,
            Reason::Unreadable
        );
        assert!(acct_protocol::valid_recovery_inspection(&agy));
    }

    #[test]
    fn owned_fence_without_journal_and_foreign_owner_are_distinct() {
        let (_root, paths) = fixture();
        let profile = paths.codex_accounts_root.parent().unwrap();
        let native = NativeResource::directory(&paths.codex_desktop_home).unwrap();
        let lease = NativeLockSet::acquire(&paths.data_dir, profile, std::slice::from_ref(&native))
            .unwrap();
        lease.mark_pending_for(&native).unwrap();
        drop(lease);
        let owned = inspect(&paths, AccountProvider::Codex);
        assert_eq!(owned.shared_state(), State::Pending);
        assert!(owned.can_review_shared_recovery());
        assert_eq!(item(&owned, Kind::NativeFence).reason, Reason::OwnedFence);
        assert_eq!(item(&owned, Kind::TransactionJournal).state, State::Clear);
        let mut another = paths.clone();
        another.data_dir = paths.data_dir.with_file_name("different");
        let foreign = inspect(&another, AccountProvider::Codex);
        assert_eq!(foreign.shared_state(), State::Pending);
        assert_eq!(
            item(&foreign, Kind::NativeFence).reason,
            Reason::ForeignFence
        );
        assert!(!foreign.can_review_shared_recovery());
        assert!(!another.data_dir.exists());
        assert_eq!(inspect(&paths, AccountProvider::Codex), owned);
    }

    #[test]
    fn journal_fenced_at_home_a_cannot_offer_recovery_for_home_b() {
        let (_root, paths) = fixture();
        let profile = paths.codex_accounts_root.parent().unwrap();
        let resource = NativeResource::directory(&paths.codex_desktop_home).unwrap();
        let held =
            NativeLockSet::acquire(&paths.data_dir, profile, std::slice::from_ref(&resource))
                .unwrap();
        held.mark_pending_for(&resource).unwrap();
        let journal = paths.data_dir.join(if cfg!(windows) {
            "pending.dpapi"
        } else {
            "pending.json"
        });
        fs::write(&journal, b"opaque transaction for home A").unwrap();
        drop(held);
        let original = inspect(&paths, AccountProvider::Codex);
        assert!(original.can_review_shared_recovery());
        let mut other = paths.clone();
        other.codex_desktop_home = profile.join("valid-other-home");
        fs::create_dir(&other.codex_desktop_home).unwrap();
        let wrong = inspect(&other, AccountProvider::Codex);
        assert_eq!(wrong.shared_state(), State::Pending);
        assert_eq!(item(&wrong, Kind::NativeFence).state, State::Clear);
        assert_eq!(
            item(&wrong, Kind::TransactionJournal).advice,
            Advice::UseOriginalContext
        );
        assert!(!wrong.can_review_shared_recovery());
        assert_eq!(inspect(&paths, AccountProvider::Codex), original);
        assert_eq!(fs::read(journal).unwrap(), b"opaque transaction for home A");
    }

    #[test]
    fn another_os_boot_cannot_reuse_identical_marker_versions() {
        let make = |boot| {
            binding_digest(
                AccountProvider::Codex,
                [1; 32],
                Some([2; 32]),
                [3; 32],
                boot,
                &[4; 16],
                [5; 32],
            )
        };
        assert_eq!(make([6; 32]), make([6; 32]));
        assert_ne!(make([6; 32]), make([7; 32]));
    }

    #[test]
    fn in_place_same_len_rewrite_with_restored_mtime_changes_marker_generation() {
        let (_root, paths) = fixture();
        fs::create_dir(&paths.data_dir).unwrap();
        let marker = paths.data_dir.join("synthetic-marker");
        fs::write(&marker, b"AAAA").unwrap();
        let original = fs::metadata(&marker).unwrap().modified().unwrap();
        let first = marker_version(&marker).unwrap().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
        fs::write(&marker, b"BBBB").unwrap();
        let handle = fs::OpenOptions::new().write(true).open(&marker).unwrap();
        handle
            .set_times(fs::FileTimes::new().set_modified(original))
            .unwrap();
        drop(handle);
        let metadata = fs::metadata(&marker).unwrap();
        assert_eq!(metadata.modified().unwrap(), original);
        assert_eq!(metadata.len(), 4);
        assert_ne!(marker_version(&marker).unwrap().unwrap(), first);
    }

    #[test]
    fn opaque_journal_replacement_changes_the_binding_without_decoding_it() {
        let (_root, paths) = fixture();
        let profile = paths.codex_accounts_root.parent().unwrap();
        let resource = NativeResource::directory(&paths.codex_desktop_home).unwrap();
        let held =
            NativeLockSet::acquire(&paths.data_dir, profile, std::slice::from_ref(&resource))
                .unwrap();
        held.mark_pending_for(&resource).unwrap();
        let journal = paths.data_dir.join(if cfg!(windows) {
            "pending.dpapi"
        } else {
            "pending.json"
        });
        crate::vault::atomic_write(&journal, b"opaque marker A").unwrap();
        let first =
            review_binding_for_native(&paths.data_dir, AccountProvider::Codex, &held).unwrap();
        drop(held);
        let reviewed = inspect(&paths, AccountProvider::Codex);
        assert_eq!(reviewed.review_binding.as_deref(), Some(first.as_str()));
        assert!(reviewed.can_review_shared_recovery());
        // Same pathname, presence, length, provider, native scope and reason:
        // only the actual transaction-marker generation differs.
        crate::vault::atomic_write(&journal, b"opaque marker B").unwrap();
        let next = inspect(&paths, AccountProvider::Codex);
        assert_eq!(next.sources, reviewed.sources);
        assert_ne!(next.review_binding, reviewed.review_binding);
        let held =
            NativeLockSet::acquire(&paths.data_dir, profile, std::slice::from_ref(&resource))
                .unwrap();
        assert!(
            verify_review_binding(&paths.data_dir, AccountProvider::Codex, &held, &first).is_err()
        );
        assert!(verify_review_binding(
            &paths.data_dir,
            AccountProvider::Codex,
            &held,
            next.review_binding.as_deref().unwrap()
        )
        .is_ok());
        assert_eq!(fs::read(journal).unwrap(), b"opaque marker B");
    }

    #[test]
    fn codex_recovery_accepts_only_the_reviewed_fence_generation() {
        let (_root, paths) = fixture();
        let profile = paths.codex_accounts_root.parent().unwrap();
        let resource = NativeResource::directory(&paths.codex_desktop_home).unwrap();
        let lease = || {
            NativeLockSet::acquire(&paths.data_dir, profile, std::slice::from_ref(&resource))
                .unwrap()
        };
        let held = lease();
        held.mark_pending_for(&resource).unwrap();
        drop(held);
        let first = inspect(&paths, AccountProvider::Codex)
            .review_binding
            .unwrap();
        let svc = crate::codex::service::Service::with_options(
            &paths.codex_desktop_home,
            &paths.data_dir,
            acct_protocol::StateBackend::Json,
            std::sync::Arc::new(crate::vault::NoopTestCrypto),
            || panic!("A fence-only recovery must not touch the native credentials"),
        )
        .unwrap();
        let result = svc.recover_reviewed(&first).unwrap();
        assert!(!result.recovered && result.status == "clear");
        assert_eq!(
            inspect(&paths, AccountProvider::Codex).shared_state(),
            State::Clear
        );

        let held = lease();
        held.mark_pending_for(&resource).unwrap();
        drop(held);
        let next = inspect(&paths, AccountProvider::Codex)
            .review_binding
            .unwrap();
        assert_ne!(first, next);
        assert!(svc.recover_reviewed(&first).is_err());
        assert_eq!(
            inspect(&paths, AccountProvider::Codex)
                .review_binding
                .as_deref(),
            Some(next.as_str())
        );
        assert_eq!(svc.recover_reviewed(&next).unwrap().status, "clear");
        assert!(!paths.codex_desktop_home.join("auth.json").exists());
        assert!(!paths.codex_desktop_home.exists());
    }

    #[test]
    fn held_resource_is_unknown_busy_without_claiming_idle() {
        let (_root, paths) = fixture();
        let profile = paths.codex_accounts_root.parent().unwrap();
        let native = NativeResource::directory(&paths.codex_desktop_home).unwrap();
        let held = NativeLockSet::acquire(&paths.data_dir, profile, &[native]).unwrap();
        let value = inspect(&paths, AccountProvider::Codex);
        assert_eq!(value.shared_state(), State::Unknown);
        assert_eq!(item(&value, Kind::NativeFence).reason, Reason::Busy);
        assert!(!value.can_review_shared_recovery());
        drop(held);
        assert_eq!(
            inspect(&paths, AccountProvider::Codex).shared_state(),
            State::Clear
        );
    }

    #[test]
    fn agy_single_resource_fence_is_not_adopted_as_full_transaction_scope() {
        let (_root, paths) = fixture();
        let profile = paths.codex_accounts_root.parent().unwrap();
        let resource = NativeResource::directory(&paths.gemini_dir()).unwrap();
        let held =
            NativeLockSet::acquire(&paths.data_dir, profile, std::slice::from_ref(&resource))
                .unwrap();
        held.mark_pending_for(&resource).unwrap();
        drop(held);
        let value = inspect(&paths, AccountProvider::Agy);
        // The transaction scope also includes the same-principal native
        // service/WCM resource. A lone fence cannot stand in for that scope.
        assert_eq!(
            item(&value, Kind::NativeFence).reason,
            Reason::ScopeMismatch
        );
        assert_eq!(value.shared_state(), State::Unknown);
        assert!(!value.can_review_shared_recovery());
        assert_eq!(
            inspect(&paths, AccountProvider::Codex).shared_state(),
            State::Clear
        );
    }

    #[test]
    fn agy_isolated_pending_is_reported_without_blocking_shared_recovery() {
        let (_root, paths) = fixture();
        let home = paths.agy_homes_dir().join("synthetic-slot");
        fs::create_dir_all(&home).unwrap();
        fs::write(home.join(".acct-run-pending"), b"opaque fixture").unwrap();
        fs::write(home.join(".acct-handoff-pending"), b"opaque fixture").unwrap();
        let value = inspect(&paths, AccountProvider::Agy);
        assert_eq!(value.shared_state(), State::Clear);
        let run = item(&value, Kind::IsolatedRun);
        assert_eq!(run.marker_count, Some(1));
        assert_eq!(run.advice, Advice::RecoverStoppedRun);
        assert_eq!(
            item(&value, Kind::IsolatedHandoff).advice,
            Advice::ReviewHandoff
        );
        fs::remove_file(home.join(".acct-run-pending")).unwrap();
        fs::create_dir(home.join(".acct-run-pending")).unwrap();
        let unreadable = inspect(&paths, AccountProvider::Agy);
        assert_eq!(unreadable.shared_state(), State::Clear);
        assert_eq!(item(&unreadable, Kind::IsolatedRun).state, State::Unknown);
        assert_eq!(
            item(&unreadable, Kind::IsolatedHandoff).state,
            State::Unknown
        );
        assert!(acct_protocol::valid_recovery_inspection(&unreadable));
    }
}
