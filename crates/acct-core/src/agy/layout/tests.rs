use super::*;
use crate::agy::slots::{AgyAccount, CredentialSource};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::json;

fn version(value: Option<&str>, supported: Option<bool>) -> VersionEvidence {
    VersionEvidence {
        value: value.map(str::to_owned),
        state: if value.is_some() {
            VersionState::Detected
        } else {
            VersionState::Unknown
        },
        supported,
    }
}
fn token(sub: &str, grant: &str) -> AgyOAuthTokenFile {
    let claims = URL_SAFE_NO_PAD.encode(json!({"sub":sub}).to_string());
    parse_cli_token(&serde_json::to_vec(&json!({
        "auth_method":"gcp", "project_id":"fixture-project","location":"eu",
        "id_token":format!("head.{claims}.sig"),"id_token_email":"fixture@example.test",
        "token":{"refresh_token":grant,"access_token":"fixture-access","expiry":"2026-12-27T00:00:00Z"}
    })).unwrap()).unwrap()
}
fn bytes(token: &AgyOAuthTokenFile) -> Vec<u8> {
    serde_json::to_vec(token).unwrap()
}
fn write(root: &Path, relative: &str, data: &[u8]) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
}
fn with_windows(
    root: &Path,
    mode: Mode,
    cfg: windows::ConfiguredFileMode,
    manager: Result<Option<Vec<u8>>, CoreError>,
    version: VersionEvidence,
) -> AgyCredentialLayoutData {
    report(
        windows_input(root, mode, cfg, || {
            assert_eq!(
                mode,
                Mode::CredentialManager,
                "file-only diagnostic attempted WCM"
            );
            manager
        }),
        version,
        Ok(None),
    )
}

#[test]
fn legacy_windows_file_detection_does_not_parse_copy_or_create_and_distinguishes_unknown_legacy_wcm(
) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("home");
    let old = "antigravity-cli/antigravity-oauth-token";
    let content = b"synthetic deliberately invalid old credential marker";
    write(&root, old, content);
    let diag = with_windows(
        &root,
        Mode::FileOnly,
        windows::ConfiguredFileMode::Enabled,
        Ok(None),
        version(Some("1.6.2"), Some(true)),
    );
    assert_eq!(diag.layout_state, Layout::LegacyOnly);
    assert_eq!(diag.legacy_cli, Some(Source::Present));
    assert_eq!(diag.legacy_desktop, Some(Source::Missing));
    assert_eq!(diag.legacy_credential_manager, Some(Source::Unknown));
    assert_eq!(diag.cli, Source::Missing);
    assert_eq!(diag.desktop, Source::Missing);
    assert_eq!(diag.recommended_action, Action::NativeReauth);
    assert!(!diag.legacy_conversion_verified);
    assert_eq!(fs::read(root.join(old)).unwrap(), content);
    assert!(!root.join(windows::UNIFIED_CLI_PATH).exists());
    assert!(!root.join(windows::UNIFIED_DESKTOP_PATH).exists());
    assert!(!serde_json::to_string(&diag)
        .unwrap()
        .contains("credential marker"));
}

#[test]
fn unified_windows_mode_detects_consistency_conflicts_and_session_unavailability() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let a = token("first-sub", "fixture-grant-a");
    let b = token("second-sub", "fixture-grant-b");
    write(root, windows::UNIFIED_CLI_PATH, &bytes(&a));
    write(root, windows::UNIFIED_DESKTOP_PATH, &bytes(&a));
    use windows::ConfiguredFileMode as Cfg;
    let supported = || version(Some("1.6.2"), Some(true));
    let ok = with_windows(root, Mode::FileOnly, Cfg::Enabled, Ok(None), supported());
    assert_eq!(ok.layout_state, Layout::Current);
    assert_eq!(ok.recommended_action, Action::None);
    assert_eq!(ok.version_supported, Some(true));
    assert_eq!(ok.legacy_cli, Some(Source::Missing));
    let keyring = with_windows(
        root,
        Mode::CredentialManager,
        Cfg::Unset,
        Ok(Some(bytes(&a))),
        supported(),
    );
    assert_eq!(keyring.layout_state, Layout::Current);
    let residual = with_windows(
        root,
        Mode::FileOnly,
        Cfg::Enabled,
        Ok(Some(bytes(&a))),
        supported(),
    );
    assert_eq!(residual.layout_state, Layout::Current);
    assert_eq!(residual.credential_manager, Some(Source::Unknown));
    assert_eq!(residual.recommended_action, Action::None);
    let mode_mismatch = with_windows(root, Mode::FileOnly, Cfg::Disabled, Ok(None), supported());
    assert_eq!(mode_mismatch.mode_matches_configuration, Some(false));
    assert_eq!(mode_mismatch.layout_state, Layout::Conflicting);
    let unavailable = with_windows(
        root,
        Mode::CredentialManager,
        Cfg::Unset,
        Err(CoreError::AgyCredentialSessionUnavailable),
        supported(),
    );
    assert_eq!(
        unavailable.credential_manager,
        Some(Source::SessionUnavailable)
    );
    assert_eq!(
        unavailable.recommended_action,
        Action::OpenInteractiveUserSession
    );
    write(root, windows::UNIFIED_DESKTOP_PATH, &bytes(&b));
    let conflict = with_windows(root, Mode::FileOnly, Cfg::Enabled, Ok(None), supported());
    assert_eq!(conflict.layout_state, Layout::Conflicting);
    assert_eq!(conflict.recommended_action, Action::ResolveConflict);
    use acct_protocol::{AgyConflictReason as R, AgyCredentialSource as C};
    assert!(conflict.conflicts.iter().any(|p| p.left == C::UnifiedCli
        && p.right == Some(C::UnifiedDesktop)
        && p.reasons.contains(&R::RefreshGrantMismatch)
        && p.reasons.contains(&R::SubjectMismatch)));
    let wm = with_windows(
        root,
        Mode::CredentialManager,
        Cfg::Unset,
        Ok(Some(bytes(&a))),
        supported(),
    );
    assert!(wm.conflicts.iter().any(|p| p.left == C::CredentialManager
        && p.right == Some(C::UnifiedDesktop)
        && p.reasons.contains(&R::RefreshGrantMismatch)));

    let mut internally_inconsistent = a.clone();
    internally_inconsistent
        .extra
        .insert("region".into(), json!("us"));
    write(
        root,
        windows::UNIFIED_DESKTOP_PATH,
        &bytes(&internally_inconsistent),
    );
    let malformed = with_windows(root, Mode::FileOnly, Cfg::Enabled, Ok(None), supported());
    assert_eq!(malformed.desktop, Source::Invalid);
    assert_eq!(malformed.layout_state, Layout::Conflicting);
    assert!(malformed
        .conflicts
        .iter()
        .any(|p| p.left == C::UnifiedDesktop
            && p.right.is_none()
            && p.reasons == vec![R::InternalRegionConflict]));

    assert_eq!(
        fs::read(root.join(windows::UNIFIED_CLI_PATH)).unwrap(),
        bytes(&a)
    );
    let wire = serde_json::to_string(&conflict).unwrap();
    for private in [
        "first-sub",
        "second-sub",
        "fixture-grant",
        "fixture-access",
        "fixture@example",
        "fixture-project",
    ] {
        assert!(!wire.contains(private));
    }
}

#[test]
fn diagnostic_does_not_infer_layout_from_version_unknown_mode_or_unsafe_file() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let a = token("subject", "fixture-token");
    write(root, windows::UNIFIED_CLI_PATH, &bytes(&a));
    write(root, windows::UNIFIED_DESKTOP_PATH, &bytes(&a));
    use std::ffi::OsStr;
    use windows::ConfiguredFileMode as Cfg;
    assert_eq!(windows_mode(None), Mode::CredentialManager);
    assert_eq!(windows_mode(Some(OsStr::new("1"))), Mode::FileOnly);
    assert_eq!(windows_mode(Some(OsStr::new("true"))), Mode::Unknown);
    let unknown = with_windows(
        root,
        Mode::Unknown,
        Cfg::Unknown,
        Ok(None),
        version(None, None),
    );
    assert_eq!(unknown.layout_state, Layout::Unknown);
    assert_eq!(unknown.mode_matches_configuration, None);
    assert_eq!(unknown.version_state, VersionState::Unknown);
    assert_eq!(unknown.agy_version, None);
    assert_eq!(unknown.recommended_action, Action::Unknown);
    let partial = with_windows(
        root,
        Mode::CredentialManager,
        Cfg::Unset,
        Ok(None),
        version(Some("1.6.2"), Some(true)),
    );
    assert_eq!(partial.layout_state, Layout::Partial);
    let old_version = with_windows(
        root,
        Mode::FileOnly,
        Cfg::Enabled,
        Ok(None),
        version(Some("1.5.26"), Some(false)),
    );
    assert_eq!(old_version.layout_state, Layout::Current);
    assert_eq!(old_version.agy_version.as_deref(), Some("1.5.26"));
    assert_eq!(
        old_version.recommended_action,
        Action::InspectUnsupportedVersion
    );
    // Oversized files are not loaded, neither layout nor provider validity are guessed.
    write(root, windows::UNIFIED_CLI_PATH, &vec![b'x'; SOURCE_MAX + 1]);
    let oversized = with_windows(
        root,
        Mode::FileOnly,
        Cfg::Enabled,
        Ok(None),
        version(Some("1.6.2"), Some(true)),
    );
    assert_eq!(oversized.cli, Source::UnsafeOrUnavailable);
    assert_eq!(oversized.layout_state, Layout::Unknown);
    // Both Unix provider layouts are represented, not inferred from a version
    // number. An unsafe old/new file cannot be silently ignored.
    let unix = report(
        unix_input(root),
        version(Some("1.6.4"), Some(true)),
        Ok(None),
    );
    assert_eq!(unix.platform, Platform::Unix);
    assert_eq!(unix.mode, Mode::UnixFiles);
    assert_eq!(unix.layout_state, Layout::Unknown);
    write(root, windows::UNIFIED_CLI_PATH, &bytes(&a));
    let unix = report(
        unix_input(root),
        version(Some("1.6.4"), Some(true)),
        Ok(None),
    );
    assert_eq!(unix.unix_file_layout, Some(UnixEvidence::Unified));
    assert_eq!(unix.layout_state, Layout::Current);
    assert_eq!(unix.cli, Source::Present);
    assert_eq!(unix.legacy_cli, Some(Source::Missing));
    // These are two distinct regular files, not the one CLI entity or a Hub alias.
    assert_eq!(unix.unix_native_writes_supported, Some(false));
    // The exact single CLI layout remains writable for the supported version.
    fs::remove_file(root.join(windows::UNIFIED_DESKTOP_PATH)).unwrap();
    let cli_only = report(
        unix_input(root),
        version(Some("1.6.4"), Some(true)),
        Ok(None),
    );
    assert_eq!(cli_only.unix_file_layout, Some(UnixEvidence::Unified));
    assert_eq!(cli_only.unix_native_writes_supported, Some(true));
    write(root, windows::UNIFIED_DESKTOP_PATH, &bytes(&a));
    write(root, "antigravity-cli/antigravity-oauth-token", &bytes(&a));
    let unix = report(
        unix_input(root),
        version(Some("1.6.4"), Some(true)),
        Ok(None),
    );
    assert_eq!(unix.unix_file_layout, Some(UnixEvidence::Mixed));
    assert_eq!(unix.layout_state, Layout::Conflicting);
    assert_eq!(unix.cli, Source::Unknown);
    assert!(
        unix.conflicts.is_empty(),
        "same-grant mixed paths are a layout ambiguity, not an invented grant conflict"
    );
}

fn slot(
    vault: &mut AgyVault,
    index: usize,
    alias: &str,
    token: AgyOAuthTokenFile,
    health: CredentialHealth,
) {
    let subject = format!("synthetic-subject-{index}");
    vault.accounts.push(AgyAccount {
        sub: subject.clone(),
        email: "fixture@example.test".into(),
        alias: alias.into(),
        disabled: false,
        status: AccountStatus::Ok,
        updated_at: 1,
    });
    vault.credentials.push(AgyCredentialSlot {
        credential_id: format!("00000000-0000-0000-0000-{index:012x}"),
        account_sub: subject,
        selector: None,
        label: "fixture".into(),
        source: CredentialSource::NativeAgyLogin,
        refresh_hash: refresh_hash(&token),
        token_payload: token,
        health,
        last_verified_at: 0,
        updated_at: 1,
    });
}

#[test]
fn saved_slot_route_summary_is_bounded_and_readonly_and_does_not_assert_grant_validity() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = Paths::from_dirs(tmp.path().join("home"), tmp.path().join("data"), None, None);
    let store = AgyStore::new(&paths);
    assert!(store.load_readonly().unwrap().is_none());
    assert!(!paths.data_dir.exists());
    let mut vault = AgyVault::default();
    for index in 0..9 {
        let mut t = token(
            &format!("synthetic-subject-{index}"),
            &format!("fixture-grant-{index}"),
        );
        match index {
            1 => {
                t.location = None;
            }
            2 => {
                t.extra.insert("region".into(), json!("us"));
            }
            3 => {
                t.id_token = None;
            }
            6 => {
                t.auth_method = Some(super::super::slots::AuthMethod::Consumer);
                t.project_id = None;
                t.location = None;
            }
            7 => {
                t.auth_method = Some(super::super::slots::AuthMethod::Consumer);
            }
            8 => {
                t.auth_method = None;
                t.project_id = None;
                t.location = None;
            }
            _ => {}
        }
        slot(
            &mut vault,
            index,
            &format!("alias-{index}"),
            t,
            if index == 5 {
                CredentialHealth::Revoked
            } else {
                CredentialHealth::Unverified
            },
        );
    }
    let pending = vault.credentials[4].clone();
    vault
        .pending_refresh
        .insert(pending.refresh_hash, pending.token_payload);
    store.save(&vault).unwrap();
    let file = paths.data_dir.join(if cfg!(windows) {
        "agy-vault.dpapi"
    } else {
        "agy-vault.json"
    });
    let before = fs::read(&file).unwrap();
    let result = report(
        unix_input(&paths.gemini_dir()),
        version(Some("1.6.2"), Some(true)),
        store.load_readonly(),
    );
    assert_eq!(result.vault_state, VaultState::Loaded);
    assert_eq!(result.saved_slot_count, 9);
    assert_eq!(result.saved_slots[6].billing, Billing::Subscription);
    assert_eq!(result.saved_slots[8].billing, Billing::Unknown);
    assert_eq!(
        result
            .saved_slots
            .iter()
            .map(|x| x.route)
            .collect::<Vec<_>>(),
        [
            Route::Exact,
            Route::Incomplete,
            Route::Conflicting,
            Route::Unverified,
            Route::PendingRotation,
            Route::Unusable,
            Route::Exact,
            Route::Conflicting,
            Route::Incomplete
        ]
    );
    let report = serde_json::to_string(&result).unwrap();
    for secret in [
        "synthetic-subject-",
        "00000000-",
        "fixture-grant-",
        "fixture-access",
        "fixture@example",
        "fixture-project",
    ] {
        assert!(!report.contains(secret), "unexpected private field");
    }
    assert_eq!(before, fs::read(&file).unwrap());
    let loaded = store.load().unwrap();
    assert_eq!(loaded.credentials, vault.credentials);
    assert_eq!(loaded.pending_refresh, vault.pending_refresh);
    assert!(!paths.gemini_dir().exists());
    assert!(!paths.agy_homes_dir().exists());
    // The existing explicit switch/isolated serializer writes the saved grant
    // in the current native format without fabricating route fields. This is
    // not a test of provider acceptance of a legacy native credential.
    let isolated = tmp.path().join("synthetic-current");
    super::super::slots::write_isolated_token(&isolated, &vault.credentials[0].token_payload)
        .unwrap();
    let roundtrip = super::super::slots::read_isolated_token(&isolated)
        .unwrap()
        .unwrap();
    assert_eq!(roundtrip, vault.credentials[0].token_payload);
    assert_eq!(refresh_hash(&roundtrip), vault.credentials[0].refresh_hash);
    assert_eq!(token_sub(&roundtrip), vault.credentials[0].account_sub);
    let mut oversized = vault.clone();
    oversized
        .credentials
        .resize(SAVED_SLOTS_MAX + 1, vault.credentials[0].clone());
    assert_eq!(slot_routes(&oversized).len(), SAVED_SLOTS_MAX);
}

#[test]
fn actual_version_probe_retains_old_plain_version_and_never_invokes_other_argv() {
    let tmp = tempfile::tempdir().unwrap();
    #[cfg(windows)]
    let path = tmp.path().join("fake-agy.cmd");
    #[cfg(unix)]
    let path = tmp.path().join("fake-agy");
    #[cfg(windows)]
    fs::write(&path,"@echo off\r\nif not \"%~1\"==\"--version\" exit /b 91\r\nif not \"%~2\"==\"\" exit /b 92\r\necho 1.5.26\r\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::write(
            &path,
            "#!/bin/sh\n[ \"$#\" = 1 ] && [ \"$1\" = --version ] || exit 91\nprintf '1.5.26\\n'\n",
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    assert_eq!(quota::detected_version(&path, 3).unwrap(), "1.5.26");
    assert!(!quota::version_supported("1.5.26"));
    assert!(quota::version(&path, 3).is_err());
    #[cfg(windows)]
    fs::write(&path, "@echo off\r\necho malformed-private-message\r\n").unwrap();
    #[cfg(unix)]
    fs::write(&path, "#!/bin/sh\nprintf 'malformed-private-message\\n'\n").unwrap();
    assert!(quota::detected_version(&path, 3).is_err());
}
