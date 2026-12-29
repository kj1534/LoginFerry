//! Local coordination for an exact OAuth refresh grant shared by otherwise
//! independent managed homes. This is NOT a distributed lock, and cannot
//! coordinate an unmodified native provider or an older LoginFerry instance.
use crate::{
    native_lock::{NativeLockSet, NativeResource},
    CoreError,
};
use sha2::{Digest, Sha256};
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Provider {
    Codex,
    Agy,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// The raw bytes remain only in local credential handling code. Do not
    /// return this private fingerprint in an envelope, log or diagnostic.
    pub(crate) fn from_refresh(raw: &str) -> Result<Self, CoreError> {
        if raw.trim().is_empty() {
            return Err(CoreError::blocked("The managed OAuth refresh grant is absent; verify the login in the original provider"));
        }
        Ok(Self(Sha256::digest(raw.as_bytes()).into()))
    }
    pub(crate) fn from_codex_auth(raw: &[u8]) -> Result<Self, CoreError> {
        crate::codex::identity::parse_auth(raw)?;
        let json: serde_json::Value = crate::vault::decode_json(raw, "authentication")?;
        let refresh = json["tokens"]["refresh_token"].as_str().ok_or_else(|| {
            CoreError::blocked("The managed Codex authorization identity could not be confirmed")
        })?;
        Self::from_refresh(refresh)
    }
    pub(crate) fn from_saved_hash(value: &str) -> Result<Self, CoreError> {
        let invalid =
            || CoreError::blocked("The managed refresh grant identity could not be confirmed");
        if value.len() != 64
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(invalid());
        }
        let mut digest = [0; 32];
        for (index, byte) in digest.iter_mut().enumerate() {
            *byte =
                u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).map_err(|_| invalid())?;
        }
        Ok(Self(digest))
    }
    pub(crate) fn private_hex(self) -> String {
        self.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }
    fn resource(self, provider: Provider) -> NativeResource {
        let mut h = Sha256::new();
        h.update(b"LoginFerry.local-managed-grant.resource.v1\0");
        h.update(match provider {
            Provider::Codex => b"codex".as_slice(),
            Provider::Agy => b"agy".as_slice(),
        });
        h.update(self.0);
        NativeResource::Grant(h.finalize().into())
    }
}

/// Exactly one managed invocation may use the same known OAuth grant on this
/// OS principal, regardless of aliases and data directory. A possible native
/// call is durably fenced *before* dispatch. No Drop clears that fence.
pub(crate) struct GrantUse {
    guard: NativeLockSet,
    original: Fingerprint,
    generation: Option<[u8; 32]>,
}

impl GrantUse {
    pub(crate) fn acquire(
        data: &Path,
        profile: &Path,
        provider: Provider,
        fingerprint: Fingerprint,
    ) -> Result<Self, CoreError> {
        let guard = NativeLockSet::acquire(data, profile, &[fingerprint.resource(provider)]).map_err(|error| {
            match error {
                CoreError::PreflightBlocked { ref message, .. } if message == "Another account operation is already running" => {
                    CoreError::blocked("The same saved OAuth refresh grant is already leased by a managed operation on this device. Wait for that operation or inspect its original account profile; another alias is not independent authorization")
                }
                _ => error,
            }
        })?;
        guard.require_clear().map_err(|_|CoreError::RecoveryRequired(
            "This managed OAuth grant has a previous unresolved use or was replaced by a newer authorization. Check its original managed profile; if the authorization is no longer current, sign in again directly to the intended provider account. Do not retry a stale copied grant.".into()))?;
        Ok(Self {
            guard,
            original: fingerprint,
            generation: None,
        })
    }
    /// Recover an exact, already-fenced grant only from the original actual
    /// data owner. The caller must independently prove the owned run marker,
    /// no positive active writer and the original credential generation.
    /// Merely absent/foreign/partial fence evidence does not permit recovery.
    pub(crate) fn recover(
        data: &Path,
        profile: &Path,
        provider: Provider,
        fingerprint: Fingerprint,
    ) -> Result<Self, CoreError> {
        let guard = NativeLockSet::acquire(data, profile, &[fingerprint.resource(provider)])?;
        let generation = guard.review_scope_generation()?;
        if generation.is_none() {
            return Err(CoreError::RecoveryRequired("The original managed grant fence could not be confirmed. Preserve the original profile and inspect its pending run; do not retry the grant from another copy.".into()));
        }
        guard.require_recovery_scope()?;
        Ok(Self {
            guard,
            original: fingerprint,
            generation,
        })
    }

    /// Crash recovery for a durably prepared or positively completed
    /// local journal phase. Hold the exact exclusive grant lock even when the
    /// fence was never published or was already cleared; callers may remove
    /// their original marker only after confirming that phase and scope. An
    /// owned complete fence is returned; foreign/partial/malformed is an error.
    pub(crate) fn recover_if_present(
        data: &Path,
        profile: &Path,
        provider: Provider,
        fingerprint: Fingerprint,
    ) -> Result<Self, CoreError> {
        let guard = NativeLockSet::acquire(data, profile, &[fingerprint.resource(provider)])?;
        let generation = guard.review_scope_generation()?;
        if guard.has_pending()? {
            guard.require_recovery_scope()?;
            if generation.is_none() {
                return Err(CoreError::RecoveryRequired("The original managed grant fence is not fully verified; preserve the original operation marker".into()));
            }
        }
        Ok(Self {
            guard,
            original: fingerprint,
            generation,
        })
    }

    /// Call immediately before a provider invocation capable of refreshing.
    /// A failed or interrupted publication cannot be treated as permission to
    /// run the provider.
    pub(crate) fn begin(&mut self) -> Result<(), CoreError> {
        self.guard.require_clear()?;
        self.guard.mark_pending()?;
        self.generation = Some(self.guard.review_scope_generation()?.ok_or_else(|| {
            CoreError::RecoveryRequired(
                "Could not confirm the new managed grant marker; the provider was not dispatched"
                    .into(),
            )
        })?);
        Ok(())
    }
    /// Snapshot to bind the original journal while this exact grant is held.
    pub(crate) fn generation(&self) -> Option<[u8; 32]> {
        self.generation
    }

    fn require_original_generation(&self) -> Result<(), CoreError> {
        if self.guard.review_scope_generation()? != self.generation() {
            return Err(CoreError::RecoveryRequired("The managed grant marker was replaced or is missing. Preserve the current evidence; the original operation cannot clear it.".into()));
        }
        Ok(())
    }

    /// A direct OS process creation returned a definite error before any
    /// provider process was successfully started, or a provider resolution
    /// check proved no call was made. This is not for timeouts, wait failures,
    /// wrapper failures, or ambiguous failures after a process was created.
    pub(crate) fn cancel_before_dispatch(self) -> Result<(), CoreError> {
        self.require_original_generation()?;
        if self.generation.is_some() {
            self.guard.clear_pending()?;
        }
        Ok(())
    }

    /// Only actual readback of the unchanged original grant and positive
    /// completion of the child/writers allows release. A verified rotation
    /// leaves the superseded grant fenced; the new grant has a separate key.
    /// If readback or child completion is unknown, leave the original fenced.
    /// This method intentionally cannot unblock an old copied grant based on
    /// a successful request which returned no matching native credential.
    pub(crate) fn finish(
        self,
        observed: Option<Fingerprint>,
        verified_completion: bool,
    ) -> Result<(), CoreError> {
        self.require_original_generation()?;
        if self.generation.is_some() && verified_completion && observed == Some(self.original) {
            self.guard.clear_pending()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    fn fixture() -> (
        tempfile::TempDir,
        std::path::PathBuf,
        std::path::PathBuf,
        std::path::PathBuf,
    ) {
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let profile = dir.path().join("profile");
        let a = dir.path().join("data-a");
        let b = dir.path().join("data-b");
        for root in [&profile, &a, &b] {
            fs::create_dir(root).unwrap();
        }
        (dir, profile, a, b)
    }

    #[test]
    fn changed_same_owner_marker_is_never_cleared_by_previous_generation() {
        let (_dir, home, data, _) = fixture();
        for name in ["cancel", "finish"] {
            let id = Fingerprint::from_refresh(name).unwrap();
            let mut grant = GrantUse::acquire(&data, &home, Provider::Codex, id).unwrap();
            grant.begin().unwrap();
            let before = grant.generation().unwrap();
            // Simulate a same-scope atomic replacement without changing the JSON.
            grant.guard.mark_pending().unwrap();
            let after = grant.guard.review_scope_generation().unwrap().unwrap();
            assert_ne!(before, after);
            let result = if name == "cancel" {
                grant.cancel_before_dispatch()
            } else {
                grant.finish(Some(id), true)
            };
            assert!(matches!(result, Err(CoreError::RecoveryRequired(_))));
            assert_eq!(
                GrantUse::recover(&data, &home, Provider::Codex, id)
                    .unwrap()
                    .generation(),
                Some(after)
            );
        }
    }

    #[test]
    fn copied_grant_is_exclusive_across_data_roots_but_other_grants_are_independent() {
        let (_dir, profile, a, b) = fixture();
        let one = Fingerprint::from_refresh("fixture-refresh-one").unwrap();
        let other = Fingerprint::from_refresh("fixture-refresh-other").unwrap();
        let mut first = GrantUse::acquire(&a, &profile, Provider::Agy, one).unwrap();
        assert!(GrantUse::acquire(&b, &profile, Provider::Agy, one).is_err());
        assert!(GrantUse::acquire(&b, &profile, Provider::Agy, other).is_ok());
        assert!(GrantUse::acquire(&b, &profile, Provider::Codex, one).is_ok());
        first.begin().unwrap();
        first.finish(Some(one), true).unwrap();
        assert!(GrantUse::acquire(&b, &profile, Provider::Agy, one).is_ok());
    }

    #[test]
    fn uncertain_or_superseded_grant_does_not_unlock_by_scope_or_timeout() {
        for observed in [
            None,
            Some(Fingerprint::from_refresh("fixture-replacement").unwrap()),
        ] {
            let (_dir, profile, a, b) = fixture();
            let one = Fingerprint::from_refresh("fixture-refresh-one").unwrap();
            let mut first = GrantUse::acquire(&a, &profile, Provider::Agy, one).unwrap();
            first.begin().unwrap();
            first.finish(observed, true).unwrap();
            for data in [&a, &b] {
                assert!(GrantUse::acquire(data, &profile, Provider::Agy, one).is_err());
                if let Some(other) = observed {
                    assert!(GrantUse::acquire(data, &profile, Provider::Agy, other).is_ok());
                }
            }
        }
    }

    #[test]
    fn crash_after_begin_and_no_positive_child_completion_retain_fence() {
        let (_dir, profile, a, b) = fixture();
        let first = Fingerprint::from_refresh("fixture-refresh-one").unwrap();
        let second = Fingerprint::from_refresh("fixture-refresh-two").unwrap();
        let mut active = GrantUse::acquire(&a, &profile, Provider::Codex, first).unwrap();
        active.begin().unwrap();
        drop(active);
        let mut active = GrantUse::acquire(&a, &profile, Provider::Codex, second).unwrap();
        active.begin().unwrap();
        active.finish(Some(second), false).unwrap();
        assert!(GrantUse::acquire(&b, &profile, Provider::Codex, first).is_err());
        assert!(GrantUse::acquire(&b, &profile, Provider::Codex, second).is_err());
    }

    #[test]
    fn fixture_child_attempts_exact_managed_grant() {
        let Some(profile) = std::env::var_os("LOGIN_FERRY_GRANT_TEST_PROFILE") else {
            return;
        };
        let data =
            std::env::var_os("LOGIN_FERRY_GRANT_TEST_DATA").expect("synthetic test data path");
        let available = std::env::var_os("LOGIN_FERRY_GRANT_TEST_AVAILABLE").is_some();
        let fingerprint = Fingerprint::from_refresh("synthetic-cross-process-grant").unwrap();
        assert_eq!(
            GrantUse::acquire(
                Path::new(&data),
                Path::new(&profile),
                Provider::Codex,
                fingerprint
            )
            .is_ok(),
            available
        );
    }

    #[test]
    fn same_grant_is_actually_locked_between_independent_processes_and_roots() {
        let (_dir, profile, a, b) = fixture();
        let fingerprint = Fingerprint::from_refresh("synthetic-cross-process-grant").unwrap();
        let mut grant = GrantUse::acquire(&a, &profile, Provider::Codex, fingerprint).unwrap();
        grant.begin().unwrap();
        let check = |available: bool| {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .args([
                    "--exact",
                    "grant_use::tests::fixture_child_attempts_exact_managed_grant",
                    "--test-threads=1",
                ])
                .env("LOGIN_FERRY_GRANT_TEST_PROFILE", &profile)
                .env("LOGIN_FERRY_GRANT_TEST_DATA", &b)
                .env_remove("LOGIN_FERRY_GRANT_TEST_AVAILABLE");
            if available {
                child.env("LOGIN_FERRY_GRANT_TEST_AVAILABLE", "1");
            }
            assert!(child.status().unwrap().success());
        };
        check(false);
        grant.finish(Some(fingerprint), true).unwrap();
        check(true);
    }
}
