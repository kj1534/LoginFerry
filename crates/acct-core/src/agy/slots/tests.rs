use std::{cell::Cell, fs};

use acct_protocol::JobBinding;
use serde_json::json;

use super::*;

struct Runner<F>(F);

impl<F: Fn(&Path) -> Result<(), CoreError>> AgyCliRunner for Runner<F> {
    fn refresh(&self, dir: &Path) -> Result<(), CoreError> {
        (self.0)(dir)
    }

    fn login(&self, dir: &Path, _json: bool) -> Result<(), CoreError> {
        (self.0)(dir)
    }
}

struct UserInfo<F>(F);

impl<F: Fn(&str) -> Result<AgyIdentity, CoreError>> UserInfoClient for UserInfo<F> {
    fn userinfo(&self, token: &str) -> Result<AgyIdentity, CoreError> {
        (self.0)(token)
    }
}

fn fixture() -> (TempDir, Paths) {
    let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = Paths::from_dirs(dir.path().join("home"), dir.path().join("data"), None, None);
    (dir, paths)
}

const EMAIL: &str = "test@example.test";
const SUBJECT: &str = "123";
const JWT: &str = "header.eyJzdWIiOiIxMjMifQ.signature";

fn token(refresh: &str, jwt: Option<&str>) -> AgyOAuthTokenFile {
    parse_cli_token(
        &serde_json::to_vec(&json!({
            "id_token_email": EMAIL,
            "id_token": jwt,
            "token": {"refresh_token": refresh, "access_token": "old-access"},
        }))
        .unwrap(),
    )
    .unwrap()
}

fn write_refresh(dir: &Path, rotation: Option<&str>) -> Result<(), CoreError> {
    let mut token = read_isolated_token(dir)?.unwrap();
    assert_eq!(token.token.access_token, "");
    assert_eq!(token.token.expiry, EXPIRED);
    token.token.access_token = "new-access".into();
    if let Some(rotation) = rotation {
        token.token.refresh_token = rotation.into();
    }
    write_isolated_token(dir, &token)
}

fn verified(access: &str) -> Result<AgyIdentity, CoreError> {
    assert_eq!(access, "new-access");
    Ok(AgyIdentity {
        email: EMAIL.into(),
        sub: SUBJECT.into(),
    })
}

fn save_fixture(store: &AgyStore<'_>, token: &AgyOAuthTokenFile, alias: &str) {
    let _lock = store.lock_clear().unwrap();
    save_live(store, &encode_json(token).unwrap(), alias).unwrap();
}

#[test]
fn archives_and_revokes_only_the_outgoing_slot() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let first = token("first", Some(JWT));
    let second = token("second", Some(JWT));
    save_fixture(&store, &first, "account");
    let source = paths.data_dir.join("import-token.json");
    fs::write(&source, encode_json(&second).unwrap()).unwrap();
    import(&paths, &source, None).unwrap();
    save_fixture(&store, &second, "account");
    let mut vault = store.load().unwrap();
    assert_eq!(vault.accounts.len(), 1);
    assert_eq!(vault.credentials.len(), 2);
    let a = vault.credentials[0].credential_id.clone();
    let b = vault.credentials[1].credential_id.clone();
    let refresh_without_rotation = Runner(|dir: &Path| write_refresh(dir, None));
    for id in [&a, &b] {
        verify_with(&paths, id, &refresh_without_rotation, &UserInfo(verified)).unwrap();
    }
    let _lock = store.lock_clear().unwrap();
    vault = store.load().unwrap();
    let archived = token("archived-first", Some(JWT));
    assert_eq!(
        vault
            .archive_outgoing_slot(SUBJECT, Some(&a), archived.clone())
            .unwrap(),
        a
    );
    assert_eq!(
        vault
            .archive_outgoing_slot(SUBJECT, Some(&a), second.clone())
            .unwrap(),
        b
    );
    assert_eq!(
        vault.slot(&a).unwrap().refresh_hash,
        refresh_hash(&archived)
    );
    assert_eq!(vault.slot(&b).unwrap().refresh_hash, refresh_hash(&second));
    store.save(&vault).unwrap();
    drop(_lock);

    let calls = Cell::new(0);
    let rejected = Runner(|_: &Path| {
        calls.set(calls.get() + 1);
        Err(CoreError::CredentialInvalid("invalid_grant".into()))
    });
    let error = verify_with(&paths, &a, &rejected, &UserInfo(verified)).unwrap_err();
    assert!(matches!(error, CoreError::CredentialInvalid(_)));
    assert_eq!(calls.get(), 2);
    let vault = store.load().unwrap();
    assert_eq!(vault.slot(&a).unwrap().health, CredentialHealth::Revoked);
    assert_eq!(vault.slot(&b).unwrap().health, CredentialHealth::Valid);
    assert_eq!(vault.accounts[0].status, AccountStatus::Ok);
    assert_eq!(
        vault
            .resolve_switch_target("account")
            .unwrap()
            .1
            .credential_id,
        b
    );
}

#[test]
fn retry_keeps_metadata_reported_by_the_first_rotation() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = token("original", Some(JWT));
    save_fixture(&store, &original, "account");
    let mut vault = store.load().unwrap();
    let slot = vault.credentials[0].clone();
    let calls = Cell::new(0);
    let runner = Runner(|dir: &Path| {
        let attempt = calls.get() + 1;
        calls.set(attempt);
        let mut written = read_isolated_token(dir)?.unwrap();
        written.token.access_token = "new-access".into();
        written.token.refresh_token = format!("rotated-{attempt}");
        // AGY reports the GCP project on the first rotation and omits it later.
        written.project_id = (attempt == 1).then(|| "gcp-project-1".to_owned());
        write_isolated_token(dir, &written)?;
        if attempt == 1 {
            return Err(CoreError::CredentialInvalid("invalid_grant".into()));
        }
        Ok(())
    });
    let expected = AgyIdentity {
        sub: SUBJECT.into(),
        email: EMAIL.into(),
    };
    let (token, _) = store
        .verify_in_isolated_dir(
            &mut vault,
            slot.token_payload.clone(),
            Some(&slot.credential_id),
            &expected,
            &runner,
            &UserInfo(verified),
        )
        .unwrap();
    assert_eq!(calls.get(), 2);
    assert_eq!(token.token.refresh_token, "rotated-2");
    assert_eq!(token.project_id.as_deref(), Some("gcp-project-1"));
}

#[test]
fn identity_mismatch_downgrades_valid_slot_without_rotation() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = token("original", Some(JWT));
    save_fixture(&store, &original, "account");
    let id = store.load().unwrap().credentials[0].credential_id.clone();
    let runner = Runner(|dir: &Path| write_refresh(dir, None));
    for (sub, email) in [("other-sub", EMAIL), (SUBJECT, "other@example.test")] {
        verify_with(&paths, &id, &runner, &UserInfo(verified)).unwrap();
        assert_eq!(
            store.load().unwrap().slot(&id).unwrap().health,
            CredentialHealth::Valid
        );
        let userinfo = UserInfo(|_: &str| {
            Ok(AgyIdentity {
                sub: sub.into(),
                email: email.into(),
            })
        });
        assert!(matches!(
            verify_with(&paths, &id, &runner, &userinfo),
            Err(CoreError::AgyIdentityMismatch)
        ));
        let vault = store.load().unwrap();
        let slot = vault.slot(&id).unwrap();
        assert_eq!(slot.health, CredentialHealth::Unverified);
        assert_eq!(slot.refresh_hash, refresh_hash(&original));
        assert_eq!(vault.accounts[0].status, AccountStatus::ValidationRequired);
    }
}

#[test]
fn rotation_is_durable_before_userinfo_even_on_network_failure_or_mismatch() {
    for mismatch in [false, true] {
        let (_dir, paths) = fixture();
        let store = AgyStore::new(&paths);
        let original = token("original", Some(JWT));
        let source_hash = refresh_hash(&original);
        save_fixture(&store, &original, "account");
        let id = store.load().unwrap().credentials[0].credential_id.clone();
        let runner = Runner(|dir: &Path| write_refresh(dir, Some("rotated")));
        let userinfo = UserInfo(|access: &str| {
            assert_eq!(access, "new-access");
            let reread = store.load().unwrap();
            assert_eq!(
                reread.pending_refresh[&source_hash].token.refresh_token,
                "rotated"
            );
            assert_eq!(
                reread.slot(&id).unwrap().token_payload.token.refresh_token,
                "rotated"
            );
            if mismatch {
                Ok(AgyIdentity {
                    sub: "other-sub".into(),
                    email: EMAIL.into(),
                })
            } else {
                Err(CoreError::CommandFailed(
                    "Google userinfo returned HTTP 503".into(),
                ))
            }
        });
        assert!(verify_with(&paths, &id, &runner, &userinfo).is_err());
        assert_eq!(
            store.load().unwrap().slot(&id).unwrap().health,
            CredentialHealth::Unverified
        );
        // A later save of the unchanged live file must preserve the cached rotation.
        save_fixture(&store, &original, "account");
        assert_eq!(
            store
                .load()
                .unwrap()
                .slot(&id)
                .unwrap()
                .token_payload
                .token
                .refresh_token,
            "rotated"
        );
        let retry = Runner(|dir: &Path| {
            let input = read_isolated_token(dir)?.unwrap();
            assert_eq!(input.token.refresh_token, "rotated");
            write_refresh(dir, None)
        });
        verify_with(&paths, &id, &retry, &UserInfo(verified)).unwrap();
        assert!(store.load().unwrap().pending_refresh.is_empty());
    }
}

#[test]
fn harvests_rotation_if_runner_fails_or_panics_after_writing() {
    for panic_after_write in [false, true] {
        let (_dir, paths) = fixture();
        let store = AgyStore::new(&paths);
        let original = token("old-refresh", Some(JWT));
        let source_hash = refresh_hash(&original);
        save_fixture(&store, &original, "account");
        let id = store.load().unwrap().credentials[0].credential_id.clone();
        let runner = Runner(|dir: &Path| {
            write_refresh(dir, Some("new-refresh"))?;
            assert!(!panic_after_write, "fake runner panicked");
            Err(CoreError::CommandFailed("fake runner failed".into()))
        });
        let userinfo = UserInfo(|_: &str| panic!("userinfo shouldn't run after failed refresh"));
        let result = catch_unwind(AssertUnwindSafe(|| {
            verify_with(&paths, &id, &runner, &userinfo)
        }));
        if panic_after_write {
            assert!(result.is_err());
        } else {
            assert!(result.unwrap().is_err());
        }
        let vault = store.load().unwrap();
        assert_eq!(
            vault.pending_refresh[&source_hash].token.refresh_token,
            "new-refresh"
        );
        assert_eq!(
            vault.slot(&id).unwrap().token_payload.token.refresh_token,
            "new-refresh"
        );
        assert_eq!(
            fs::read_dir(paths.data_dir.join("verify")).unwrap().count(),
            0
        );
    }
}

#[test]
fn imports_tools_refresh_only_array_and_rejects_incomplete_exports_atomically() {
    let (dir, paths) = fixture();
    let export = dir.path().join("tools-export.json");
    let raw = br#"[{"email":"one@example.test","refresh_token":"synthetic-refresh"}]"#;
    fs::write(&export, [b"\xef\xbb\xbf", raw.as_slice()].concat()).unwrap();
    let store = AgyStore::new(&paths);
    let data = import(&paths, &export, Some("Fixture")).unwrap();
    assert_eq!(data.alias, "Fixture");
    import(&paths, &export, None).unwrap();
    let vault = store.load().unwrap();
    assert_eq!(vault.credentials.len(), 1);
    let credential = &vault.credentials[0];
    assert_eq!(credential.source, CredentialSource::AntigravityTools);
    assert_eq!(
        credential.token_payload.token.refresh_token,
        "synthetic-refresh"
    );
    assert_eq!(credential.token_payload.token.expiry, EXPIRED);
    assert!(credential.token_payload.token.access_token.is_empty());
    assert!(
        parse_cli_token(raw).is_err(),
        "the live token format remains strict"
    );

    fs::write(
        &export,
        br#"[
        {"email":"other@example.test","refresh_token":"synthetic-other"},
        {"email":"invalid@example.test"}
    ]"#,
    )
    .unwrap();
    let error = import(&paths, &export, None).unwrap_err();
    assert!(error.to_string().contains("entry 2"));
    assert_eq!(store.load().unwrap().credentials.len(), 1);
}

#[test]
fn imports_tools_refresh_only_credentials_into_the_verified_email_account() {
    let (dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = token("fixture-original", Some(JWT));
    save_fixture(&store, &original, "Verified account");
    let runner = Runner(|dir: &Path| write_refresh(dir, None));
    verify_with(&paths, "Verified account", &runner, &UserInfo(verified)).unwrap();

    let export = dir.path().join("tools-export.json");
    fs::write(
        &export,
        encode_json(
            &json!([{ "email": EMAIL.to_ascii_uppercase(), "refresh_token": "fixture-new" }]),
        )
        .unwrap(),
    )
    .unwrap();
    let imported = import(&paths, &export, None).unwrap();
    assert_eq!(imported.alias, "Verified account");

    let vault = store.load().unwrap();
    assert_eq!(vault.accounts.len(), 1);
    assert_eq!(vault.resolve_account(EMAIL).unwrap().sub, SUBJECT);
    assert_eq!(vault.credentials.len(), 2);
    assert_eq!(
        vault.preferred_slot(SUBJECT).unwrap().refresh_hash,
        refresh_hash(&original)
    );
    let added = vault
        .credentials
        .iter()
        .find(|slot| slot.source == CredentialSource::AntigravityTools)
        .unwrap();
    assert_eq!(added.account_sub, SUBJECT);
    assert_eq!(added.health, CredentialHealth::Unverified);
}

#[test]
fn rejects_tools_email_ambiguity_without_saving_a_partial_import() {
    let (dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let mut vault = AgyVault::default();
    for (subject, alias) in [(SUBJECT, "First"), ("456", "Second")] {
        vault
            .ensure_account(subject, EMAIL, Some(alias), None)
            .unwrap();
        vault.add_slot(subject, token(alias, None), CredentialSource::DeviceCapture);
    }
    store.save(&vault).unwrap();
    let export = dir.path().join("tools-export.json");
    fs::write(
        &export,
        encode_json(&json!([
            { "email": "other@example.test", "refresh_token": "fixture-other" },
            { "email": EMAIL, "refresh_token": "fixture-ambiguous" }
        ]))
        .unwrap(),
    )
    .unwrap();
    let before = fs::read(store.path()).unwrap();
    let error = import(&paths, &export, None).unwrap_err();
    assert!(
        matches!(error, CoreError::InvalidArgs(ref message) if message.contains("matches multiple AGY accounts"))
    );
    assert_eq!(fs::read(store.path()).unwrap(), before);

    fs::write(
        &export,
        encode_json(
            &json!([{ "email": EMAIL, "sub": "456", "refresh_token": "fixture-confirmed" }]),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(import(&paths, &export, None).unwrap().alias, "Second");
    assert_eq!(store.load().unwrap().accounts.len(), 2);
}

#[test]
fn imports_tools_without_rewriting_source_and_merges_verified_identity() {
    let (dir, paths) = fixture();
    let root = dir.path().join("tools");
    fs::create_dir_all(root.join("accounts")).unwrap();
    let write_index = |ids: &[&str]| {
        let accounts: Vec<_> = ids.iter().map(|id| json!({ "id": id })).collect();
        let contents = encode_json(&json!({ "accounts": accounts })).unwrap();
        fs::write(root.join("accounts.json"), &contents).unwrap();
        contents
    };
    for (id, refresh) in [("first", "a"), ("backup-1", "a"), ("second_2", "b")] {
        let contents = encode_json(&json!({
            "name": "Tools account",
            "email": EMAIL,
            "token": { "refresh_token": refresh, "expiry_timestamp": 1730000000000_i64 },
        }))
        .unwrap();
        fs::write(root.join(format!("accounts/{id}.json")), contents).unwrap();
    }
    write_index(&["first", "../escape"]);
    let store = AgyStore::new(&paths);
    assert!(import(&paths, &root, None).is_err());
    assert!(store.load().unwrap().accounts.is_empty());
    #[cfg(unix)]
    {
        let link = root.join("accounts/link.json");
        std::os::unix::fs::symlink(root.join("accounts/first.json"), &link).unwrap();
        write_index(&["link"]);
        assert!(import(&paths, &root, None).is_err());
    }
    let index = write_index(&["first", "backup-1", "second_2"]);
    assert_eq!(import(&paths, &root, None).unwrap().alias, "Tools account");
    import(&paths, &root, None).unwrap();
    assert_eq!(fs::read(root.join("accounts.json")).unwrap(), index);
    let vault = store.load().unwrap();
    assert_eq!(vault.accounts[0].sub, unverified_sub(EMAIL));
    assert_eq!(vault.credentials.len(), 2);
    assert_eq!(
        vault.credentials[0].token_payload.token.expiry,
        "2024-10-27T03:33:20Z"
    );

    let native = dir.path().join("native.json");
    fs::write(&native, encode_json(&token("native", Some(JWT))).unwrap()).unwrap();
    import(&paths, &native, Some("Canonical")).unwrap();
    let runner = Runner(|dir: &Path| write_refresh(dir, None));
    assert_eq!(
        verify_with(&paths, "Tools account", &runner, &UserInfo(verified))
            .unwrap()
            .alias,
        "Canonical"
    );
    let vault = store.load().unwrap();
    assert_eq!(vault.accounts.len(), 1);
    assert_eq!(vault.accounts[0].sub, SUBJECT);
    assert_eq!(vault.credentials.len(), 3);
    assert!(vault
        .credentials
        .iter()
        .all(|slot| slot.account_sub == SUBJECT));
}

#[cfg(unix)]
#[test]
fn list_and_remove_track_the_live_slot_without_deleting_the_live_file() {
    let (_dir, paths) = fixture();
    let live = token("live", Some(JWT));
    write_isolated_token(&paths.gemini_dir(), &live).unwrap();
    assert_eq!(list_checked(&paths).unwrap()[0].alias, "active");
    save(&paths, "saved").unwrap();
    rename(&paths, EMAIL, "renamed").unwrap();
    let entries = list_checked(&paths).unwrap();
    assert_eq!(entries[0].alias, "renamed");
    assert!(entries[0].active);
    assert_eq!(active_alias(&paths).unwrap().as_deref(), Some("renamed"));
    remove(&paths, "renamed").unwrap();
    assert!(paths.gemini_dir().join(TOKEN_PATH).is_file());
    assert_eq!(list_checked(&paths).unwrap()[0].alias, "active");
}

#[test]
fn removal_retires_verified_legacy_and_hashed_homes_and_can_be_retried() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = token("original", Some(JWT));
    save_fixture(&store, &original, "saved");
    let vault = store.load().unwrap();
    let root = paths.agy_homes_dir();
    let hashed = root.join(managed_home_name(&vault.credentials[0].credential_id));
    let legacy = root.join("saved");
    let old_alias = root.join("former-name");
    let unrelated = root.join("unrelated");
    write_isolated_token(&legacy, &original).unwrap();
    write_isolated_token(&old_alias, &original).unwrap();
    write_isolated_token(&unrelated, &token("foreign-refresh", None)).unwrap();
    fs::write(legacy.join("settings.json"), "{}").unwrap();
    let jobs: BTreeMap<_, _> = [("former", &old_alias), ("unrelated", &unrelated)]
        .into_iter()
        .map(|(id, path)| {
            (
                id.into(),
                JobBinding {
                    job_id: id.into(),
                    provider: AccountProvider::Agy,
                    alias: "saved".into(),
                    home_dir: home_string(path),
                    credential_id: None,
                    sub: None,
                    created_at: "2026-12-11T00:00:00Z".into(),
                    resume_command: None,
                    restart_hint: None,
                },
            )
        })
        .collect();
    headless::store_jobs(&paths.data_dir, &jobs).unwrap();

    let token_path = hashed.join(TOKEN_PATH);
    fs::create_dir_all(&token_path).unwrap();
    let error = remove(&paths, "saved").unwrap_err();
    assert!(error.to_string().contains("retry account removal"));
    assert!(store.load().unwrap().credentials == vault.credentials);
    assert_eq!(headless::load_jobs(&paths.data_dir).unwrap(), jobs);

    fs::remove_dir(&token_path).unwrap();
    write_isolated_token(&hashed, &original).unwrap();
    remove(&paths, "saved").unwrap();
    assert!(store.load().unwrap().credentials.is_empty());
    assert!(headless::load_jobs(&paths.data_dir).unwrap().is_empty());
    assert!(!hashed.exists() && !old_alias.exists());
    assert!(!legacy.join(TOKEN_PATH).exists());
    assert!(legacy.join("settings.json").is_file());
    assert!(unrelated.join(TOKEN_PATH).is_file());
}

#[test]
fn isolated_login_stores_the_token_and_removes_its_private_directory() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let _lock = store.lock_clear().unwrap();
    let runner = Runner(|dir: &Path| {
        assert!(dir.starts_with(paths.data_dir.join("verify")));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(dir)?.permissions().mode() & 0o777, 0o700);
        }
        write_isolated_token(dir, &token("login-refresh", None))
    });
    assert_eq!(
        login_with(&store, "new-login", true, &runner)
            .unwrap()
            .alias,
        "new-login"
    );
    let vault = store.load().unwrap();
    let slot = &vault.credentials[0];
    assert!(slot.source == CredentialSource::NativeAgyLogin);
    assert_eq!(slot.token_payload.token.refresh_token, "login-refresh");
    assert_eq!(
        fs::read_dir(paths.data_dir.join("verify")).unwrap().count(),
        0
    );
    assert!(!paths.gemini_dir().exists());
}

#[test]
fn extracts_only_provider_action_urls() {
    let action_url = |text: &str| {
        let error = classify_account_action(text.as_bytes(), b"", None)?;
        account_action_details(&error)?["action_url"]
            .as_str()
            .map(str::to_owned)
    };
    assert_eq!(
        action_url("Sign in again: https://accounts.google.com/o/oauth2/auth?x=1, then retry.")
            .as_deref(),
        Some("https://accounts.google.com/o/oauth2/auth?x=1")
    );
    assert_eq!(
        action_url("\"https://support.google.com/accounts/answer/1\".").as_deref(),
        Some("https://support.google.com/accounts/answer/1")
    );
    assert_eq!(
        action_url("https://antigravity.google.com/appeal\n").as_deref(),
        Some("https://antigravity.google.com/appeal")
    );
    // Control characters terminate the URL instead of leaking into it.
    assert_eq!(
        action_url("https://myaccount.google.com/x\u{7}y").as_deref(),
        Some("https://myaccount.google.com/x")
    );
    assert_eq!(action_url("https://example.test/verify"), None);
    assert_eq!(action_url("no link here"), None);
    assert_eq!(action_url("https://accounts.google.com.evil.test/x"), None);
    assert_eq!(
        action_url("https://accounts.google.com/appeal?%2573tate=fixture"),
        None
    );
}

#[test]
fn blocked_refresh_error_carries_the_action_url() {
    let url = "https://support.google.com/accounts/answer/1";
    let error = classify_account_action(url.as_bytes(), b"", None).unwrap();
    assert_eq!(error.code(), acct_protocol::error_codes::PREFLIGHT_BLOCKED);
    assert_eq!(account_action_details(&error).unwrap()["action_url"], url);
    assert!(classify_account_action(b"invalid_grant", b"", None).is_none());
}

#[test]
fn verification_url_keeps_the_slot_and_returns_the_action_link() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    save_fixture(&store, &token("original", Some(JWT)), "account");
    let id = store.load().unwrap().credentials[0].credential_id.clone();
    let url = "https://accounts.google.com/signin/continue?sarp=1";
    let runner = Runner(move |_: &Path| {
        Err(CoreError::CommandFailed(format!(
            "AGY reported an error. Open {url} to continue."
        )))
    });
    let data = verify_with(&paths, "account", &runner, &UserInfo(verified)).unwrap();
    assert_eq!(data.action, AccountAction::Verify);
    assert_eq!(data.verified, Some(false));
    assert_eq!(data.action_url.as_deref(), Some(url));
    assert_eq!(data.action_email.as_deref(), Some(EMAIL));
    let vault = store.load().unwrap();
    assert_eq!(vault.accounts[0].status, AccountStatus::ValidationRequired);
    // The credential itself is untouched, so it must not be revoked.
    assert_ne!(vault.slot(&id).unwrap().health, CredentialHealth::Revoked);
    assert_eq!(
        vault.slot(&id).unwrap().token_payload.token.refresh_token,
        "original"
    );
}

#[test]
fn refresh_challenges_without_safe_urls_keep_the_slot_but_plain_grant_errors_revoke_it() {
    let (dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let source = dir.path().join("import-token.json");
    fs::write(&source, encode_json(&token("original", None)).unwrap()).unwrap();
    import(&paths, &source, Some("account")).unwrap();
    let mut vault = store.load().unwrap();
    let id = vault.credentials[0].credential_id.clone();
    assert_eq!(vault.credentials[0].health, CredentialHealth::Unverified);
    let binary = mock_program(dir.path(), "agy");
    let runner = NativeAgyRunner { binary: &binary };
    let output = dir.path().join("refresh-error.txt");

    for response in [
        "invalid_grant. Visit https://accounts.google.com/appeal?state=fixture-secret",
        "invalid_grant. Verify your identity to continue.",
    ] {
        fs::write(&output, response).unwrap();
        // Start in Ok to show that verification persists the account status change.
        vault.accounts[0].status = AccountStatus::Ok;
        store.save(&vault).unwrap();
        let error = runner.refresh(dir.path()).unwrap_err();
        assert_eq!(
            account_action_details(&error).unwrap(),
            &json!({"reason": "action_required"})
        );
        assert!(!error.to_string().contains("fixture-secret"));
        let data = verify_with(&paths, "account", &runner, &UserInfo(verified)).unwrap();
        assert_eq!(data.verified, Some(false));
        assert_eq!(data.action_url, None);
        vault = store.load().unwrap();
        assert_eq!(vault.accounts[0].status, AccountStatus::ValidationRequired);
        assert_eq!(
            vault.slot(&id).unwrap().health,
            CredentialHealth::Unverified
        );
    }

    fs::write(output, "invalid_grant").unwrap();
    let error = verify_with(&paths, "account", &runner, &UserInfo(verified)).unwrap_err();
    assert!(matches!(error, CoreError::CredentialInvalid(_)));
    let vault = store.load().unwrap();
    assert_eq!(vault.slot(&id).unwrap().health, CredentialHealth::Revoked);
    assert_eq!(vault.accounts[0].status, AccountStatus::Revoked);
}

const RUN_MOCK: &str = r####"
use std::{env, fs, path::PathBuf, process};

fn main() {
    let base = env::current_exe().unwrap().parent().unwrap().to_path_buf();
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().is_some_and(|arg|arg=="helper") {
        let mut held = None::<fs::File>;
        #[cfg(target_os="linux")]
        if args[1].starts_with("detach") {
            extern "C" { fn setsid() -> i32; fn close(fd:i32)->i32; }
            assert!(unsafe{setsid()} > 0);
            if args[1]=="detach-close" {
                for fd in 0..4096 { unsafe{close(fd);} }
                let lock = PathBuf::from(&args[2]).join("antigravity-cli/presence/fixture.lock");
                fs::create_dir_all(lock.parent().unwrap()).unwrap();
                let file = fs::File::create(lock).unwrap();
                file.lock().unwrap();
                held = Some(file);
            }
        }
        fs::write(base.join("ready"),"").unwrap();
        for _ in 0..450 {
            if base.join("release").exists() { break; }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        drop(held);
        fs::write(base.join("survived"),"").unwrap();
        return;
    }
    if args.get(1).is_some_and(|arg| arg == "models") {
        eprintln!("{}", fs::read_to_string(base.join("refresh-error.txt")).unwrap());
        process::exit(1);
    }
    let mut lines = vec![
        args.join(" "),
        env::var("AGY_CLI_FORCE_FILE_TOKEN_STORAGE").unwrap_or_else(|_| "-".into()),
    ];
    if let Some(dir) = args.iter().find_map(|arg| arg.strip_prefix("--gemini_dir=")) {
        let token = PathBuf::from(dir).join("antigravity-cli/antigravity-oauth-token");
        let raw = fs::read_to_string(&token).unwrap();
        if base.join("strip-metadata").exists() {
            // Simulate agy rewriting the credential without optional metadata.
            fs::write(
                &token,
                "{\"id_token_email\":\"test@example.test\",\"token\":{\"refresh_token\":\"rotated\",\"access_token\":\"new-access\"}}",
            )
            .unwrap();
        } else {
            fs::write(
                &token,
                raw.replace("original", "rotated").replace("old-access", "new-access"),
            )
            .unwrap();
        }
        if let Some(mode) = args.get(1).filter(|mode|matches!(mode.as_str(),"linger"|"orphan"|"detach"|"detach-close")) {
            let _helper = process::Command::new(env::current_exe().unwrap()).args(["helper",mode,dir]).spawn().unwrap();
            for _ in 0..250 {
                if base.join("ready").exists() { break; }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert!(base.join("ready").exists());
            if mode=="linger" {
                eprintln!("AGY_ERROR: {{\"status\":\"RESOURCE_EXHAUSTED\",\"error_code\":429,\"retryable\":true}}");
                std::thread::sleep(std::time::Duration::from_secs(30));
            }
        }
    }
    lines.push(String::new());
    fs::write(base.join("run-log.txt"), lines.join("\n")).unwrap();
    println!("{{\"job_id\":\"stdout-job\"}}");
    eprintln!("[cospan] job stderr-job started");
    process::exit(37);
}
"####;

fn mock_program(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    let source = dir.join(format!("mock-{name}.rs"));
    fs::write(&source, RUN_MOCK).unwrap();
    let compiler = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let output = std::process::Command::new(compiler)
        .arg(&source)
        .arg("-o")
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    path
}

fn run_log(dir: &Path) -> (String, String) {
    let log = fs::read_to_string(dir.join("run-log.txt")).unwrap();
    let mut lines = log.lines();
    (
        lines.next().unwrap_or_default().to_owned(),
        lines.next().unwrap_or_default().to_owned(),
    )
}

#[test]
fn run_injects_the_isolated_gemini_dir_binds_jobs_and_persists_rotations() {
    let (dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    save_fixture(&store, &token("original", Some(JWT)), "saved");
    let id = store.load().unwrap().credentials[0].credential_id.clone();
    let binary = mock_program(dir.path(), "agy");
    let args = [binary.into_os_string(), OsString::from("login")];
    let result = run(&paths, RunTarget::Alias("saved"), false, &args).unwrap();
    assert_eq!(result.exit_code, 37);
    assert!(result.binding_error.is_none(), "{:?}", result.binding_error);

    let home = paths.agy_homes_dir().join(super::managed_home_name(&id));
    let (argv, force) = run_log(dir.path());
    assert_eq!(argv, format!("--gemini_dir={} login", home.display()));
    #[cfg(windows)]
    assert_eq!(force, "1");
    #[cfg(unix)]
    assert_eq!(force, "-");

    let jobs = headless::list_jobs(&paths.data_dir, None).unwrap();
    assert_eq!(
        jobs.bindings
            .iter()
            .map(|binding| (
                binding.job_id.as_str(),
                binding.provider,
                binding.alias.as_str(),
                binding.home_dir.as_str()
            ))
            .collect::<Vec<_>>(),
        [
            (
                "stderr-job",
                AccountProvider::Agy,
                "saved",
                home_string(&home).as_str()
            ),
            (
                "stdout-job",
                AccountProvider::Agy,
                "saved",
                home_string(&home).as_str()
            ),
        ]
    );

    let vault = store.load().unwrap();
    let token = &vault.slot(&id).unwrap().token_payload.token;
    assert_eq!(token.refresh_token, "rotated");
    assert_eq!(token.access_token, "new-access");
    assert_eq!(vault.pending_refresh.len(), 1);
    assert!(home.join(TOKEN_PATH).is_file());
}

#[test]
fn run_leaves_non_agy_programs_untouched_and_skips_job_binding() {
    let (dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    save_fixture(&store, &token("original", Some(JWT)), "saved");
    let binary = mock_program(dir.path(), "tool");
    let args = [binary.into_os_string(), OsString::from("alpha")];
    let result = run(&paths, RunTarget::Alias("saved"), true, &args).unwrap();
    assert_eq!(result.exit_code, 37);
    assert!(result.binding_error.is_none());
    let (argv, force) = run_log(dir.path());
    assert_eq!(argv, "alpha");
    assert_eq!(
        force,
        std::env::var("AGY_CLI_FORCE_FILE_TOKEN_STORAGE").unwrap_or_else(|_| "-".into())
    );
    assert!(headless::list_jobs(&paths.data_dir, None)
        .unwrap()
        .bindings
        .is_empty());
    let vault = store.load().unwrap();
    assert_eq!(
        vault.credentials[0].token_payload.token.refresh_token,
        "original"
    );
}

#[test]
fn run_for_job_uses_the_bound_home_and_rejects_other_providers() {
    let (dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    save_fixture(&store, &token("original", Some(JWT)), "saved");
    let vault = store.load().unwrap();
    let id = vault.credentials[0].credential_id.clone();
    let sub = vault.accounts[0].sub.clone();
    let home = paths.agy_homes_dir().join(super::managed_home_name(&id));
    let binding =
        |provider, credential_id: Option<String>, sub: Option<String>, home_dir: String| {
            JobBinding {
                job_id: "job".into(),
                provider,
                alias: "saved".into(),
                credential_id,
                sub,
                home_dir,
                created_at: "2026-12-11T00:00:00Z".into(),
                resume_command: None,
                restart_hint: None,
            }
        };
    let mut jobs = BTreeMap::new();
    jobs.insert(
        "job".to_owned(),
        binding(
            AccountProvider::Agy,
            Some(id),
            Some(sub),
            home_string(&home),
        ),
    );
    headless::store_jobs(&paths.data_dir, &jobs).unwrap();
    let binary = mock_program(dir.path(), "agy");
    let args = [binary.into_os_string()];
    let result = run(&paths, RunTarget::ForJob("job"), false, &args).unwrap();
    assert_eq!(result.exit_code, 37);
    assert!(result.binding_error.is_none());
    let (argv, _) = run_log(dir.path());
    // The journal spelling is the path the run actually uses.
    assert_eq!(argv, format!("--gemini_dir={}", home.display()));

    for (provider, home_dir, expected) in [
        (AccountProvider::Codex, home_string(&home), "bound to Codex"),
        (
            AccountProvider::Agy,
            home_string(&paths.data_dir.join("elsewhere")),
            "outside the isolated AGY homes directory",
        ),
        (
            AccountProvider::Agy,
            home_string(&paths.agy_homes_dir().join("saved")),
            "does not match a verified credential and home",
        ),
    ] {
        let mut jobs = BTreeMap::new();
        jobs.insert("job".to_owned(), binding(provider, None, None, home_dir));
        headless::store_jobs(&paths.data_dir, &jobs).unwrap();
        let error = match run(&paths, RunTarget::ForJob("job"), true, &args) {
            Err(error) => error,
            Ok(result) => panic!("expected a rejected job, got exit {}", result.exit_code),
        };
        assert!(error.to_string().contains(expected), "{error}");
    }
}

#[test]
fn remove_cleans_unreferenced_legacy_home_after_rename() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    save_fixture(&store, &token("original", Some(JWT)), "before");
    let legacy = paths.agy_homes_dir().join("before");
    create_private_dir(&legacy).unwrap();
    write_isolated_token(&legacy, &token("original", Some(JWT))).unwrap();

    rename(&paths, "before", "after").unwrap();
    remove(&paths, "after").unwrap();
    assert!(
        !legacy.exists(),
        "legacy home must not retain token after rename+remove"
    );
}

const PROJECT: &str = "gcp-project-1";
const LOCATION: &str = "us-central1";
const USER_TIER: &str = "standard";
const WIF_PROVIDER: &str = "//iam.googleapis.com/projects/1/providers/x";

fn business_token(refresh: &str) -> AgyOAuthTokenFile {
    parse_cli_token(
        &serde_json::to_vec(&json!({
            "auth_method": "business",
            "id_token_email": EMAIL,
            "id_token": JWT,
            "project_id": PROJECT,
            "location": LOCATION,
            "user_tier": USER_TIER,
            "writer_id": "writer-1",
            "wif_provider": WIF_PROVIDER,
            "license_type": "enterprise",
            "future_flag": {"nested": [1, 2]},
            "token": {
                "refresh_token": refresh,
                "access_token": "old-access",
                "expires_in": 3600
            },
        }))
        .unwrap(),
    )
    .unwrap()
}

#[test]
fn auth_methods_distinguish_omitted_from_explicit_consumer() {
    for (raw, expected) in [
        (None, None),
        (Some(""), None),
        (Some("consumer"), Some(AuthMethod::Consumer)),
        (Some("CONSUMER"), Some(AuthMethod::Consumer)),
        (Some("business"), Some(AuthMethod::Business)),
        (Some(" GCP "), Some(AuthMethod::Gcp)),
        (Some(" Business "), Some(AuthMethod::Business)),
        (
            Some("workspace"),
            Some(AuthMethod::Other("workspace".into())),
        ),
    ] {
        let mut value = json!({
            "id_token_email": EMAIL,
            "token": {"refresh_token": "refresh"}
        });
        if let Some(raw) = raw {
            value["auth_method"] = json!(raw);
        }
        let token = parse_cli_token(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(token.auth_method, expected, "{raw:?}");
        let serialized = serde_json::to_value(&token).unwrap();
        match &expected {
            Some(method) => assert_eq!(serialized["auth_method"], method.as_str()),
            None => assert!(serialized.get("auth_method").is_none(), "{serialized}"),
        }
    }
    assert!(AuthMethod::Business.is_business());
    assert!(!AuthMethod::Consumer.is_business());
    assert_eq!(AuthMethod::Other("workspace".into()).as_str(), "workspace");
    assert!(!AuthMethod::Other("workspace".into()).is_business());
}

#[test]
fn business_metadata_survives_import_save_and_verification() {
    let (dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let business = business_token("original");
    let source = dir.path().join("business.json");
    fs::write(&source, encode_json(&business).unwrap()).unwrap();
    import(&paths, &source, Some("work")).unwrap();
    let id = store.load().unwrap().credentials[0].credential_id.clone();
    assert!(store.load().unwrap().credentials[0].token_payload == business);

    save_fixture(&store, &business, "work");
    assert!(
        store.load().unwrap().credentials[0]
            .token_payload
            .project_id
            .as_deref()
            == Some(PROJECT)
    );

    // The isolated home receives the complete credential, and a refresh that
    // drops optional metadata must not erase it from the slot.
    let runner = Runner(|dir: &Path| {
        let mut written = read_isolated_token(dir)?.unwrap();
        assert!(written.is_business());
        assert_eq!(written.project_id.as_deref(), Some(PROJECT));
        assert_eq!(written.writer_id.as_deref(), Some("writer-1"));
        assert_eq!(written.extra["future_flag"], json!({"nested": [1, 2]}));
        written.auth_method = None;
        written.project_id = None;
        written.location = None;
        written.user_tier = None;
        written.wif_provider = None;
        written.license_type = None;
        written.writer_id = Some("rewritten".into());
        written.extra.clear();
        written.token.access_token = "new-access".into();
        written.token.refresh_token = "rotated".into();
        write_isolated_token(dir, &written)
    });
    verify_with(&paths, "work", &runner, &UserInfo(verified)).unwrap();

    let vault = store.load().unwrap();
    let slot = vault.slot(&id).unwrap();
    assert_eq!(slot.health, CredentialHealth::Valid);
    let token = &slot.token_payload;
    assert!(token.is_business());
    assert_eq!(token.project_id.as_deref(), Some(PROJECT));
    assert_eq!(token.location.as_deref(), Some(LOCATION));
    assert_eq!(token.user_tier.as_deref(), Some(USER_TIER));
    assert_eq!(token.wif_provider.as_deref(), Some(WIF_PROVIDER));
    assert_eq!(token.license_type.as_deref(), Some("enterprise"));
    assert_eq!(token.extra["future_flag"], json!({"nested": [1, 2]}));
    // A value the refresh did write back wins over the stored one.
    assert_eq!(token.writer_id.as_deref(), Some("rewritten"));
    assert_eq!(token.token.refresh_token, "rotated");
    assert_eq!(token.token.access_token, "new-access");
}

#[test]
fn account_entries_expose_business_metadata_for_saved_and_live_accounts() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    save_fixture(&store, &business_token("original"), "work");
    let vault = store.load().unwrap();
    let entries = account_entries(&vault, None);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].alias, "work");
    assert_eq!(entries[0].auth_method.as_deref(), Some("business"));
    assert_eq!(entries[0].project_id.as_deref(), Some(PROJECT));
    assert_eq!(entries[0].location.as_deref(), Some(LOCATION));
    assert_eq!(entries[0].user_tier.as_deref(), Some(USER_TIER));

    // An unsaved live business credential reports its own metadata as "active".
    let live = encode_json(&business_token("unsaved")).unwrap();
    let entries = account_entries(&vault, Some(live));
    let active = entries
        .iter()
        .find(|entry| entry.alias == "active")
        .unwrap();
    assert!(active.active);
    assert_eq!(active.auth_method.as_deref(), Some("business"));
    assert_eq!(active.project_id.as_deref(), Some(PROJECT));
    let work = entries.iter().find(|entry| entry.alias == "work").unwrap();
    assert!(!work.active);
    assert_eq!(work.auth_method.as_deref(), Some("business"));
    assert_eq!(work.project_id.as_deref(), Some(PROJECT));
}

#[test]
fn tools_imports_keep_export_fields_out_of_the_credential() {
    let (dir, paths) = fixture();
    let root = dir.path().join("tools");
    fs::create_dir_all(root.join("accounts")).unwrap();
    fs::write(
        root.join("accounts.json"),
        encode_json(&json!({"accounts": [{"id": "one", "name": "Tools account"}]})).unwrap(),
    )
    .unwrap();
    fs::write(
        root.join("accounts/one.json"),
        encode_json(&json!({
            "name": "Tools account",
            "email": EMAIL,
            "token": {"refresh_token": "tools-refresh", "project_id": PROJECT},
        }))
        .unwrap(),
    )
    .unwrap();
    import(&paths, &root, None).unwrap();
    let token = &AgyStore::new(&paths).load().unwrap().credentials[0].token_payload;
    assert_eq!(token.project_id.as_deref(), Some(PROJECT));
    assert!(token.extra.is_empty());
}

#[test]
fn run_preserves_business_metadata_when_the_child_rewrites_the_credential() {
    let (dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    save_fixture(&store, &business_token("original"), "work");
    let id = store.load().unwrap().credentials[0].credential_id.clone();
    fs::write(dir.path().join("strip-metadata"), "").unwrap();
    let binary = mock_program(dir.path(), "agy");
    let args = [binary.into_os_string(), OsString::from("login")];
    let result = run(&paths, RunTarget::Alias("work"), false, &args).unwrap();
    assert_eq!(result.exit_code, 37);
    let vault = store.load().unwrap();
    let token = &vault.slot(&id).unwrap().token_payload;
    assert_eq!(token.token.refresh_token, "rotated");
    assert!(token.is_business());
    assert_eq!(token.project_id.as_deref(), Some(PROJECT));
    assert_eq!(token.location.as_deref(), Some(LOCATION));
    assert_eq!(token.extra["future_flag"], json!({"nested": [1, 2]}));
}

#[test]
fn rotation_keeps_business_metadata_when_userinfo_fails_and_agy_omits_it() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let business = business_token("original");
    let source_hash = refresh_hash(&business);
    save_fixture(&store, &business, "work");
    let id = store.load().unwrap().credentials[0].credential_id.clone();
    // AGY rotates the credential and rewrites the file without optional metadata.
    let runner = Runner(|dir: &Path| {
        let written = parse_cli_token(
            &encode_json(&json!({
                "id_token_email": EMAIL,
                "token": {"refresh_token": "rotated", "access_token": "new-access"},
            }))
            .unwrap(),
        )?;
        write_isolated_token(dir, &written)
    });
    let userinfo = UserInfo(|_: &str| {
        Err(CoreError::CommandFailed(
            "Google userinfo returned HTTP 503".into(),
        ))
    });
    assert!(verify_with(&paths, "work", &runner, &userinfo).is_err());

    let vault = store.load().unwrap();
    // Neither the stashed pending token nor the slot may lose its metadata.
    for token in [
        &vault.pending_refresh[&source_hash],
        &vault.slot(&id).unwrap().token_payload,
    ] {
        assert_eq!(token.token.refresh_token, "rotated");
        assert!(token.is_business());
        assert_eq!(token.project_id.as_deref(), Some(PROJECT));
        assert_eq!(token.location.as_deref(), Some(LOCATION));
        assert_eq!(token.user_tier.as_deref(), Some(USER_TIER));
        assert_eq!(token.writer_id.as_deref(), Some("writer-1"));
        assert_eq!(token.wif_provider.as_deref(), Some(WIF_PROVIDER));
        assert_eq!(token.license_type.as_deref(), Some("enterprise"));
        assert_eq!(token.extra["future_flag"], json!({"nested": [1, 2]}));
    }
}

#[test]
fn saving_a_metadata_poor_live_token_keeps_the_slot_metadata() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    save_fixture(&store, &business_token("original"), "work");
    // The same credential as AGY rewrites it, without any optional metadata.
    let live = parse_cli_token(
        &encode_json(&json!({
            "id_token_email": EMAIL,
            "id_token": JWT,
            "token": {"refresh_token": "original", "access_token": "new-access"},
        }))
        .unwrap(),
    )
    .unwrap();
    save_fixture(&store, &live, "work");

    let vault = store.load().unwrap();
    let token = &vault.credentials[0].token_payload;
    assert_eq!(token.token.access_token, "new-access");
    assert!(token.is_business());
    assert_eq!(token.project_id.as_deref(), Some(PROJECT));
    assert_eq!(token.location.as_deref(), Some(LOCATION));
    assert_eq!(token.user_tier.as_deref(), Some(USER_TIER));
    assert_eq!(token.writer_id.as_deref(), Some("writer-1"));
    assert_eq!(token.wif_provider.as_deref(), Some(WIF_PROVIDER));
    assert_eq!(token.license_type.as_deref(), Some("enterprise"));
    assert_eq!(token.extra["future_flag"], json!({"nested": [1, 2]}));
}

#[test]
fn an_explicit_consumer_method_is_not_overwritten_by_omitted_metadata() {
    let mut written = token("original", Some(JWT));
    let mut candidate = business_token("original");
    candidate.auth_method = Some(AuthMethod::Consumer);
    merge_token_metadata(&mut written, &candidate);
    assert_eq!(written.auth_method, Some(AuthMethod::Consumer));
    // Omitted fields still come from the candidate.
    assert_eq!(written.project_id.as_deref(), Some(PROJECT));
    assert_eq!(written.extra["future_flag"], json!({"nested": [1, 2]}));

    let mut omitted = token("original", Some(JWT));
    merge_token_metadata(&mut omitted, &business_token("original"));
    assert_eq!(omitted.auth_method, Some(AuthMethod::Business));
}

#[test]
fn verification_waits_for_exclusive_run_ownership_to_end() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    save_fixture(&store, &token("fixture-refresh", Some(JWT)), "work");
    let id = store.load().unwrap().credentials[0].credential_id.clone();
    let guard = lock_run_home(&paths.agy_homes_dir(), &id).unwrap();
    let runner = Runner(|dir: &Path| write_refresh(dir, None));
    let result = verify_with(&paths, "work", &runner, &UserInfo(verified));
    assert!(matches!(result, Err(CoreError::PreflightBlocked { .. })));
    assert!(!paths.data_dir.join("verify").exists());
    drop(guard);
    assert_eq!(
        verify_with(&paths, "work", &runner, &UserInfo(verified))
            .unwrap()
            .verified,
        Some(true)
    );
}

fn gcp_token(refresh: &str) -> AgyOAuthTokenFile {
    let mut gcp = business_token(refresh);
    gcp.auth_method = Some(AuthMethod::Gcp);
    gcp.location = None;
    gcp.extra.insert("region".into(), json!("global"));
    gcp
}

#[test]
fn encrypted_backup_preserves_all_billing_routes_and_disabled_revoked_slots() {
    use crate::backup;
    let (_a, src) = fixture();
    let (_b, dest) = fixture();
    let store = AgyStore::new(&src);
    let mut vault = AgyVault::default();
    let mut other = gcp_token("billing-2");
    other.project_id = Some("another-project".into());
    for (name, payload) in [
        ("basic", token("personal", Some(JWT))),
        ("cloud", gcp_token("billing-1")),
        ("cloud", gcp_token("billing-1-secondary")),
        ("second", other),
        ("basic", token("revoked", Some(JWT))),
    ] {
        register(
            &mut vault,
            payload,
            Some(name),
            CredentialSource::NativeAgyLogin,
        )
        .unwrap();
    }
    vault.accounts[0].disabled = true;
    vault.credentials.last_mut().unwrap().health = CredentialHealth::Revoked;
    vault.credentials[0].health = CredentialHealth::Valid;
    vault.credentials[1].health = CredentialHealth::Valid;
    vault.credentials[2].health = CredentialHealth::Valid;
    store.save(&vault).unwrap();
    let pass = b"temporary fixture passphrase";
    let file = backup::create(&src, AccountProvider::Agy, pass).unwrap();
    assert_eq!(file.accounts, 5);
    let destination = dest.data_dir.join("backups");
    fs::create_dir_all(&destination).unwrap();
    fs::copy(
        src.data_dir.join("backups").join(&file.name),
        destination.join(&file.name),
    )
    .unwrap();
    let restored = backup::inspect(&dest, &file.name, pass, true).unwrap();
    assert_eq!((restored.restored, restored.skipped), (5, 0));
    let actual = AgyStore::new(&dest).load().unwrap();
    assert_eq!(actual.visible_accounts().len(), 3);
    assert!(actual.accounts[0].disabled);
    assert!(actual.resolve_switch_target("basic").is_err());
    assert!(actual.active.is_none());
    assert_eq!(actual.credentials.len(), 5);
    for (original, recovered) in vault.credentials.iter_mut().zip(&actual.credentials) {
        assert_ne!(original.credential_id, recovered.credential_id);
        original.credential_id.clone_from(&recovered.credential_id);
        assert_eq!(original, recovered);
    }
    let again = backup::inspect(&dest, &file.name, pass, true).unwrap();
    assert_eq!((again.restored, again.skipped), (0, 5));
}

#[test]
fn restoring_a_secondary_credential_preserves_the_newer_local_preference() {
    let mut vault = AgyVault::default();
    register(
        &mut vault,
        gcp_token("local"),
        Some("renamed"),
        CredentialSource::DeviceCapture,
    )
    .unwrap();
    let saved = vault.clone();
    let mut older = AgyVault::default();
    register(
        &mut older,
        gcp_token("other"),
        Some("cloud"),
        CredentialSource::DeviceCapture,
    )
    .unwrap();
    older.credentials[0].health = CredentialHealth::Valid;
    assert_eq!(
        restore_missing(&mut vault, older.accounts, older.credentials).unwrap(),
        1
    );
    assert_eq!(vault.credentials.len(), 2);
    assert_eq!(
        vault.resolve_switch_target("renamed").unwrap().1,
        &saved.credentials[0]
    );
}

#[test]
fn same_google_sub_has_independent_consumer_and_gcp_aliases_and_live_metadata() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let mut consumer = token("basic", Some(JWT));
    consumer.auth_method = Some(AuthMethod::Consumer);
    let gcp = gcp_token("billing");
    let mut other = gcp_token("billing2");
    other.project_id = Some("another-project".into());
    save_fixture(&store, &consumer, "personal");
    save_fixture(&store, &gcp, "cloud");
    save_fixture(&store, &other, "second");
    let vault = store.load().unwrap();
    assert_eq!(vault.accounts.len(), 1);
    assert_eq!(vault.visible_accounts().len(), 3);
    for (alias, token) in [("personal", &consumer), ("cloud", &gcp), ("second", &other)] {
        let (_, slot) = vault.resolve_switch_target(alias).unwrap();
        assert_eq!(slot.token_payload, *token);
        let raw = encode_json(token).unwrap();
        assert_eq!(live_account(&vault, &raw).unwrap().alias, alias);
        let entries = account_entries(&vault, Some(raw));
        assert_eq!(entries.iter().filter(|row| row.active).count(), 1);
        let active = entries.iter().find(|row| row.active).unwrap();
        assert_eq!(active.alias, alias);
        assert_eq!(active.location.as_deref(), token.effective_location());
        assert_eq!(active.auth_method.as_deref(), token.auth_method_str());
        if token.is_business() {
            assert_eq!(active.location.as_deref(), Some("global"));
            assert_eq!(active.auth_method.as_deref(), Some("gcp"));
        }
    }
    let mut drift = gcp.clone();
    drift.auth_method = Some(AuthMethod::Consumer);
    let raw = encode_json(&drift).unwrap();
    assert!(live_account(&vault, &raw).is_none());
    assert_eq!(
        account_entries(&vault, Some(raw.clone()))
            .iter()
            .find(|row| row.active)
            .unwrap()
            .alias,
        "active"
    );
    assert!(save_live(&store, &raw, "cloud").is_err());
    assert!(rename(&paths, "cloud", "personal").is_err());
    assert!(rename(&paths, "personal", "cloud").is_err());
    assert_eq!(store.load().unwrap().credentials, vault.credentials);
    rename(&paths, "cloud", "biz").unwrap();
    assert_eq!(
        store
            .load()
            .unwrap()
            .resolve_switch_target("biz")
            .unwrap()
            .1
            .token_payload,
        gcp
    );
    remove(&paths, "personal").unwrap();
    remove(&paths, "second").unwrap();
    let saved = store.load().unwrap();
    assert_eq!(saved.visible_accounts().len(), 1);
    assert_eq!(
        saved.resolve_switch_target("biz").unwrap().1.token_payload,
        gcp
    );
}

#[test]
fn legacy_routes_and_late_identity_verification_preserve_their_billing_alias() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    save_fixture(&store, &token("basic", Some(JWT)), "personal");
    let mut gcp = gcp_token("project");
    gcp.id_token = None;
    save_fixture(&store, &gcp, "cloud");
    assert_eq!(store.load().unwrap().accounts.len(), 2);
    let result = verify_with(
        &paths,
        "cloud",
        &Runner(|dir: &Path| write_refresh(dir, Some("rotation"))),
        &UserInfo(verified),
    )
    .unwrap();
    assert_eq!(result.alias, "cloud");
    let mut vault = store.load().unwrap();
    assert_eq!(vault.accounts.len(), 1);
    let slot = vault.resolve_switch_target("cloud").unwrap().1;
    assert_eq!(slot.token_payload.token.refresh_token, "rotation");
    assert_eq!(slot.token_payload.extra["region"], "global");
    assert_eq!(
        vault
            .resolve_switch_target("personal")
            .unwrap()
            .1
            .token_payload
            .token
            .refresh_token,
        "basic"
    );
    for slot in &mut vault.credentials {
        slot.selector = None;
    }
    store.save(&vault).unwrap();
    let restored = store.load().unwrap();
    assert_eq!(restored.visible_accounts().len(), 2);
    assert_eq!(
        restored
            .resolve_switch_target("personal-gcp")
            .unwrap()
            .1
            .token_payload
            .extra["region"],
        "global"
    );
    assert_eq!(restored.credentials, store.load().unwrap().credentials);
}

#[test]
fn pending_rotation_blocks_all_writers_until_confirmed_recovery() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    save_fixture(&store, &gcp_token("before"), "cloud");
    let plan = prepare_run(&paths, &store, RunTarget::Alias("cloud")).unwrap();
    let id = plan.slot.credential_id.clone();
    let marker = plan.dir.join(RUN_PENDING);
    atomic_write(
        &marker,
        sha256(&encode_json(&plan.slot).unwrap()).as_bytes(),
    )
    .unwrap();
    let after = gcp_token("after");
    write_isolated_token(&plan.dir, &after).unwrap();
    let dir = plan.dir.clone();
    drop(plan);
    let never = Runner(|_: &Path| panic!("verify ran before interrupted token recovery"));
    assert!(matches!(
        verify_with(&paths, "cloud", &never, &UserInfo(verified)),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert!(prepare_run(&paths, &store, RunTarget::Alias("cloud")).is_err());
    assert!(store
        .check_switch_idle(&store.load().unwrap(), &id)
        .is_err());
    assert!(rename(&paths, "cloud", "different").is_err());
    assert!(remove(&paths, "cloud").is_err());
    let guard =
        OperationLock::at(&dir.join("antigravity-cli/presence"), "conversation.lock").unwrap();
    assert!(recover_run(&paths, "cloud").is_err());
    assert!(marker.exists());
    assert_eq!(
        store
            .load()
            .unwrap()
            .slot(&id)
            .unwrap()
            .token_payload
            .token
            .refresh_token,
        "before"
    );
    drop(guard);
    recover_run(&paths, "cloud").unwrap();
    assert!(!marker.exists());
    assert_eq!(
        store.load().unwrap().slot(&id).unwrap().token_payload,
        after
    );
    prepare_run(&paths, &store, RunTarget::Alias("cloud")).unwrap();
}

#[test]
fn timed_out_or_exited_parent_stops_its_tree_before_slot_writeback() {
    let (temp, paths) = fixture();
    let binary = mock_program(temp.path(), "agy");
    let store = AgyStore::new(&paths);
    save_fixture(&store, &token("original", Some(JWT)), "work");
    for (mode, expected, direct) in [("linger", 124, false), ("orphan", 37, true)] {
        let result = run_with_timeout(
            &paths,
            RunTarget::Alias("work"),
            direct,
            &[binary.clone().into_os_string(), mode.into()],
            2,
        )
        .unwrap();
        assert_eq!(result.exit_code, expected);
        assert!(result.token_persistence_error.is_none());
        assert!(temp.path().join("ready").is_file());
        fs::write(temp.path().join("release"), "").unwrap();
        let plan = prepare_run(&paths, &store, RunTarget::Alias("work")).unwrap();
        assert!(!plan.dir.join(RUN_PENDING).exists());
        assert_eq!(plan.slot.token_payload.token.refresh_token, "rotated");
        thread::sleep(Duration::from_millis(100));
        assert!(!temp.path().join("survived").exists());
        for name in ["ready", "release"] {
            fs::remove_file(temp.path().join(name)).unwrap();
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn detached_pipe_holder_or_closed_fds_with_busy_presence_cannot_publish_rotation() {
    let (temp, paths) = fixture();
    let binary = mock_program(temp.path(), "agy");
    let store = AgyStore::new(&paths);
    save_fixture(&store, &token("original", Some(JWT)), "work");
    for mode in ["detach", "detach-close"] {
        let started = Instant::now();
        let result = run_with_timeout(
            &paths,
            RunTarget::Alias("work"),
            false,
            &[binary.clone().into_os_string(), mode.into()],
            3,
        );
        fs::write(temp.path().join("release"), "").unwrap();
        assert!(matches!(result, Err(CoreError::RecoveryRequired(_))));
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(prepare_run(&paths, &store, RunTarget::Alias("work")).is_err());
        assert_eq!(
            store.load().unwrap().credentials[0]
                .token_payload
                .token
                .refresh_token,
            "original"
        );
        for _ in 0..200 {
            if temp.path().join("survived").exists() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        for name in ["ready", "release", "survived"] {
            fs::remove_file(temp.path().join(name)).unwrap();
        }
        recover_run(&paths, "work").unwrap();
        assert_eq!(
            store.load().unwrap().credentials[0]
                .token_payload
                .token
                .refresh_token,
            "rotated"
        );
        // Use another synthetic slot for the next rotation.
        remove(&paths, "work").unwrap();
        save_fixture(&store, &token("original", Some(JWT)), "work");
    }
}

#[test]
fn login_and_import_keep_same_email_routes_selectable_with_same_different_or_missing_sub() {
    for subject in [Some(JWT), Some("header.eyJzdWIiOiI0NTYifQ.signature"), None] {
        for login in [true, false] {
            let (temp, paths) = fixture();
            let store = AgyStore::new(&paths);
            let mut personal = token("personal", Some(JWT));
            personal.auth_method = Some(AuthMethod::Consumer);
            save_fixture(&store, &personal, "personal");
            let mut cloud = gcp_token("project");
            cloud.id_token = subject.map(str::to_owned);
            let add = |alias: &str| {
                if login {
                    let _lock = store.lock_clear().unwrap();
                    login_with(
                        &store,
                        alias,
                        true,
                        &Runner(|dir: &Path| write_isolated_token(dir, &cloud)),
                    )
                } else {
                    let file = temp.path().join("fixture.json");
                    fs::write(&file, encode_json(&cloud).unwrap()).unwrap();
                    import(&paths, &file, Some(alias))
                }
            };
            assert!(add("personal").is_err());
            assert_eq!(store.load().unwrap().credentials.len(), 1);
            assert_eq!(add("project").unwrap().alias, "project");
            let vault = store.load().unwrap();
            assert_eq!(
                vault.accounts.len(),
                if subject == Some(JWT) { 1 } else { 2 }
            );
            assert_eq!(vault.visible_accounts().len(), 2);
            for (alias, expected) in [("personal", &personal), ("project", &cloud)] {
                assert_eq!(
                    &vault.resolve_switch_target(alias).unwrap().1.token_payload,
                    expected
                );
                assert_eq!(
                    live_account(&vault, &encode_json(expected).unwrap())
                        .unwrap()
                        .alias,
                    alias
                );
            }
        }
    }
}
