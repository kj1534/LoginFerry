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

// Native callers inspect the actual shared store. Synthetic run fixtures
// inject an absent shared login and must never access Windows Credential Manager.
fn run(
    paths: &Paths,
    target: RunTarget<'_>,
    no_job_bind: bool,
    args: &[OsString],
) -> Result<RunResult, CoreError> {
    let settings = retry_settings(paths)?;
    run_configured(
        paths,
        target,
        no_job_bind,
        args,
        settings.enabled.then_some(settings.timeout_secs),
        |_| Ok(None),
    )
}
fn run_with_timeout(
    paths: &Paths,
    target: RunTarget<'_>,
    no_job_bind: bool,
    args: &[OsString],
    seconds: u64,
) -> Result<RunResult, CoreError> {
    check_timeout(seconds)?;
    run_configured(paths, target, no_job_bind, args, Some(seconds), |_| {
        Ok(None)
    })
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

fn confirmed_consumer_token(refresh: &str) -> AgyOAuthTokenFile {
    let mut token = token(refresh, Some(JWT));
    token.auth_method = Some(AuthMethod::Consumer);
    token
}

#[test]
fn auto_and_checked_capture_do_not_read_or_save_during_other_native_transaction() {
    let (tmp, paths) = fixture();
    let mut alternate = paths.clone();
    alternate.data_dir = tmp.path().join("alternate-data");
    let token = confirmed_consumer_token("fixture-live-save");
    let raw = encode_json(&token).unwrap();
    let store = AgyStore::new(&alternate);
    let vault = store.load().unwrap();
    let (state, logical) = capture_info(&vault, &token, None, false).unwrap();
    let expected = scoped_capture(&alternate, &vault, &raw, &logical, state).unwrap();
    let reads = Cell::new(0);
    let read = || {
        reads.set(reads.get() + 1);
        Ok(Some(raw.clone()))
    };
    let scope = if cfg!(windows) {
        SharedNativeScope::Windows
    } else {
        SharedNativeScope::Linux
    };
    let native = native_lease(&paths, scope, true).unwrap();
    assert!(save_if_new_with(&alternate, read).unwrap().is_none());
    assert!(save_checked_with(&alternate, "fixture", &expected, read).is_err());
    assert_eq!(reads.get(), 0);
    assert!(store.load().unwrap().accounts.is_empty());
    native.mark_pending().unwrap();
    drop(native);
    assert!(matches!(
        save_if_new_with(&alternate, read),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert!(matches!(
        save_checked_with(&alternate, "fixture", &expected, read),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert_eq!(reads.get(), 0);
    assert!(store.load().unwrap().accounts.is_empty());
    let original = native_lease(&paths, scope, true).unwrap();
    clear_native_pending(&paths, &original).unwrap();
    drop(original);
    assert!(save_checked_with(&alternate, "fixture", &expected, read).is_ok());
    assert_eq!(store.load().unwrap().accounts.len(), 1);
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

// These fixtures represent independently authorized grants, not a capture
// of the native client's shared login. Register them without marking active.
fn register_fixture(store: &AgyStore<'_>, token: &AgyOAuthTokenFile, alias: &str) {
    let _lock = store.lock_clear().unwrap();
    let mut vault = store.load().unwrap();
    register(
        &mut vault,
        token.clone(),
        Some(alias),
        CredentialSource::NativeAgyLogin,
    )
    .unwrap();
    store.save(&vault).unwrap();
}

#[test]
fn shared_capture_state_uses_subject_route_and_grant_not_active_or_alias() {
    use acct_protocol::LoginSaveState::*;
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let mut tok = token("fixture-alpha", Some(JWT));
    tok.auth_method = Some(AuthMethod::Consumer);
    let row = |token: &AgyOAuthTokenFile| {
        let v = store.load().unwrap();
        let raw = encode_json(token).unwrap();
        display_entries(
            &v,
            live::Live::from_file(&v, Some(&raw)),
            Some(&raw),
            Some(&paths),
        )
        .into_iter()
        .find(|r| r.active)
        .unwrap()
    };
    let a = row(&tok);
    assert_eq!(a.login_save_state, Some(Unsaved));
    assert_eq!(a.login_save_binding.as_ref().unwrap().len(), 64);
    let expected = a.login_save_binding.unwrap();
    let raw = encode_json(&tok).unwrap();
    let mut other = tok.clone();
    other.id_token = Some("header.eyJzdWIiOiJvdGhlciJ9.signature".into());
    let changed = encode_json(&other).unwrap();
    let mut same = tok.clone();
    same.token.refresh_token = "another session of same subject".into();
    let independent = encode_json(&same).unwrap();
    assert!(save_checked_with(&paths, "personal", &expected, || Ok(Some(
        independent.clone()
    )))
    .is_err());
    assert!(
        save_checked_with(&paths, "personal", &expected, || Ok(Some(changed.clone()))).is_err()
    );
    let n = Cell::new(0);
    assert!(save_checked_with(&paths, "personal", &expected, || {
        n.set(n.get() + 1);
        Ok(Some(if n.get() == 1 {
            raw.clone()
        } else {
            changed.clone()
        }))
    })
    .is_err());
    assert!(store.load().unwrap().accounts.is_empty());
    save_checked_with(&paths, "personal", &expected, || Ok(Some(raw.clone()))).unwrap();
    assert!(save_checked_with(&paths, "again", &expected, || Ok(Some(raw.clone()))).is_err());
    assert_eq!(row(&tok).login_save_state, Some(Saved));
    tok.token.refresh_token = "fixture-independent".into();
    assert_eq!(row(&tok).login_save_state, Some(AccountOnly));
    tok.id_token = None;
    assert!(row(&tok).login_save_state.is_none());
}

fn exact_cloud(grant: &str, region: &str, license: &str, wif: &str) -> AgyOAuthTokenFile {
    let mut token = gcp_token(grant);
    token.location = Some(region.into());
    token.extra.remove("region");
    token.license_type = Some(license.into());
    token.wif_provider = Some(wif.into());
    token
}

#[test]
fn native_capture_and_auto_save_preserve_verified_consumer_project_region_and_subtype_aliases() {
    use acct_protocol::LoginSaveState::*;
    let (_tmp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let personal = confirmed_consumer_token("consumer-grant");
    save_fixture(&store, &personal, "personal");
    let us = exact_cloud("us-payg", "us", "payg", "fixture-wif-a");
    let eu = exact_cloud("eu-payg", "eu", "payg", "fixture-wif-a");
    let enterprise = exact_cloud("eu-enterprise", "eu", "enterprise", "fixture-wif-a");
    let wif_other = exact_cloud("eu-enterprise-wif", "eu", "enterprise", "fixture-wif-b");
    let classify = |token: &AgyOAuthTokenFile| {
        let vault = store.load().unwrap();
        let raw = encode_json(token).unwrap();
        capture_info(&vault, token, vault.active_slot(&raw, token), false).map(|v| v.0)
    };
    for (index, token) in [&us, &eu, &enterprise, &wif_other].into_iter().enumerate() {
        assert_eq!(classify(token), Some(Unsaved));
        let raw = encode_json(token).unwrap();
        if index % 2 == 0 {
            let vault = store.load().unwrap();
            let (state, logical) = capture_info(&vault, token, None, false).unwrap();
            let checked = scoped_capture(&paths, &vault, &raw, &logical, state).unwrap();
            let alias = format!("explicit-{index}");
            save_checked_with(&paths, &alias, &checked, || Ok(Some(raw.clone()))).unwrap();
        } else {
            assert!(save_if_new_with(&paths, || Ok(Some(raw.clone())))
                .unwrap()
                .is_some());
        }
        assert_eq!(classify(token), Some(Saved));
        assert!(save_if_new_with(&paths, || Ok(Some(raw.clone())))
            .unwrap()
            .is_none());
    }
    let saved = store.load().unwrap();
    assert_eq!(saved.accounts.len(), 1);
    assert_eq!(saved.visible_accounts().len(), 5);
    assert_eq!(
        saved
            .resolve_switch_target("personal")
            .unwrap()
            .1
            .token_payload,
        personal
    );
    for token in [&us, &eu, &enterprise, &wif_other] {
        let slot = saved
            .credentials
            .iter()
            .find(|s| s.refresh_hash == refresh_hash(token))
            .unwrap();
        let alias = slot.alias(&saved.accounts[0]);
        assert_eq!(
            saved.resolve_switch_target(alias).unwrap().1.credential_id,
            slot.credential_id
        );
        assert_eq!(&slot.token_payload, token);
    }
}

#[test]
fn capture_refuses_ambiguous_routes_revoked_overlap_pending_grant_and_cross_owner_claim() {
    use acct_protocol::LoginSaveState::*;
    let (_tmp, paths) = fixture();
    let store = AgyStore::new(&paths);
    save_fixture(
        &store,
        &confirmed_consumer_token("consumer-grant"),
        "personal",
    );
    let us = exact_cloud("us-payg", "us", "payg", "fixture-wif-a");
    save_fixture(&store, &us, "cloud-us");
    let mut saved = store.load().unwrap();
    let id = saved
        .resolve_switch_target("cloud-us")
        .unwrap()
        .1
        .credential_id
        .clone();
    let classify = |vault: &AgyVault, token: &AgyOAuthTokenFile| {
        let raw = encode_json(token).unwrap();
        capture_info(vault, token, vault.active_slot(&raw, token), false).map(|v| v.0)
    };
    let mut unknown = us.clone();
    unknown.token.refresh_token = "unknown-subtype".into();
    unknown.license_type = None;
    unknown.wif_provider = None;
    assert_eq!(classify(&saved, &unknown), Some(AccountOnly));
    let raw = encode_json(&unknown).unwrap();
    assert!(save_live(&store, &raw, "unknown").is_err());
    assert!(save_if_new_with(&paths, || Ok(Some(raw.clone())))
        .unwrap()
        .is_none());
    saved.revoke_slot(&id).unwrap();
    assert_eq!(classify(&saved, &unknown), None);
    let mut pending = us.clone();
    pending.token.refresh_token = "pending-grant".into();
    saved
        .pending_refresh
        .insert(refresh_hash(&us), pending.clone());
    assert!(saved.switch_pending_conflict(saved.slot(&id).unwrap()));
    assert_eq!(classify(&saved, &pending), None);
    assert_eq!(
        classify(
            &saved,
            &exact_cloud("distinct-eu", "eu", "payg", "fixture-wif-a")
        ),
        Some(Unsaved)
    );
    let mut copied = us;
    copied.id_token = Some("header.eyJzdWIiOiI5OTkifQ.signature".into());
    copied.id_token_email = "other@example.invalid".into();
    assert_eq!(classify(&saved, &copied), None);
    store.save(&saved).unwrap();
    assert!(save_live(&store, &encode_json(&pending).unwrap(), "pending").is_err());
    assert_eq!(store.load().unwrap().credentials.len(), 2);
}

#[test]
fn ordinary_reauthorization_requires_exact_region_license_and_wif_and_keeps_original_grant() {
    let (_tmp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = exact_cloud("original-grant", "us", "enterprise", "fixture-wif-a");
    save_fixture(&store, &original, "cloud");
    let before = store.load().unwrap();
    for scenario in [
        "region",
        "license",
        "wif",
        "missing-license",
        "missing-region",
        "missing-wif",
    ] {
        let mut token = original.clone();
        token.token.refresh_token = "replacement-grant".into();
        match scenario {
            "region" => token.location = Some("eu".into()),
            "license" => token.license_type = Some("payg".into()),
            "wif" => token.wif_provider = Some("fixture-wif-b".into()),
            "missing-license" => token.license_type = None,
            "missing-region" => token.location = None,
            "missing-wif" => token.wif_provider = None,
            _ => unreachable!(),
        }
        let _lock = store.lock_clear().unwrap();
        assert!(
            login_with(
                &store,
                "cloud",
                false,
                &Runner(|dir: &Path| write_isolated_token(dir, &token))
            )
            .is_err(),
            "{scenario}"
        );
        assert_eq!(store.load().unwrap().credentials, before.credentials);
    }
    let mut matching = original.clone();
    matching.token.refresh_token = "confirmed-replacement".into();
    let _lock = store.lock_clear().unwrap();
    login_with(
        &store,
        "cloud",
        false,
        &Runner(|dir: &Path| write_isolated_token(dir, &matching)),
    )
    .unwrap();
    let after = store.load().unwrap();
    assert_eq!(after.credentials.len(), 1);
    assert_eq!(
        after.credentials[0].credential_id,
        before.credentials[0].credential_id
    );
    assert_eq!(after.credentials[0].token_payload, matching);
    let mut unknown = original;
    unknown.license_type = None;
    let mut other_unknown = unknown.clone();
    other_unknown.token.refresh_token = "unproven-subtype".into();
    assert!(!unknown.replacement_route_matches(&other_unknown));
}

#[test]
fn ambiguous_legacy_named_route_and_unresolved_pending_chain_never_choose_a_sibling() {
    let (_tmp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let us = exact_cloud("us-old", "us", "enterprise", "fixture-wif-a");
    let eu = exact_cloud("eu-old", "eu", "enterprise", "fixture-wif-a");
    register_fixture(&store, &us, "cloud-us");
    register_fixture(&store, &eu, "cloud-eu");
    let mut vault = store.load().unwrap();
    for slot in &mut vault.credentials {
        slot.selector = Some("legacy-ambiguous".into());
    }
    assert!(vault.resolve_switch_target("legacy-ambiguous").is_err());
    let first = vault.credentials[0].clone();
    let old = exact_cloud("historical-grant", "us", "enterprise", "fixture-wif-a");
    vault
        .pending_refresh
        .insert(refresh_hash(&old), first.token_payload.clone());
    assert!(!vault.switch_pending_conflict(&first));
    let next = exact_cloud("unconfirmed-next", "us", "enterprise", "fixture-wif-a");
    vault
        .pending_refresh
        .insert(first.refresh_hash.clone(), next);
    assert!(vault.switch_pending_conflict(&first));
    assert!(!vault.switch_pending_conflict(&vault.credentials[1]));
}

#[test]
fn archives_and_revokes_only_the_outgoing_slot() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let first = token("first", Some(JWT));
    let second = token("second", Some(JWT));
    register_fixture(&store, &first, "account");
    let source = paths.data_dir.join("import-token.json");
    fs::write(&source, encode_json(&second).unwrap()).unwrap();
    import(&paths, &source, None).unwrap();
    register_fixture(&store, &second, "account");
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
    assert_eq!(calls.get(), 1);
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
    for (sub, email) in [("other-sub", EMAIL), (SUBJECT, "other@example.test")] {
        let (_dir, paths) = fixture();
        let store = AgyStore::new(&paths);
        let original = token("original", Some(JWT));
        register_fixture(&store, &original, "account");
        let id = store.load().unwrap().credentials[0].credential_id.clone();
        let runner = Runner(|dir: &Path| write_refresh(dir, None));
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
        assert!(store.acquire_grant(&original).is_err());
    }
}

#[test]
fn rotation_is_durable_before_userinfo_even_on_network_failure_or_mismatch() {
    for mismatch in [false, true] {
        let (_dir, paths) = fixture();
        let store = AgyStore::new(&paths);
        let original = token("original", Some(JWT));
        let source_hash = refresh_hash(&original);
        register_fixture(&store, &original, "account");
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
                "original"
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
        // A later save of the unchanged live file must preserve the unassigned
        // rotation without replacing the original slot.
        register_fixture(&store, &original, "account");
        assert_eq!(
            store
                .load()
                .unwrap()
                .slot(&id)
                .unwrap()
                .token_payload
                .token
                .refresh_token,
            "original"
        );
        let after = store.load().unwrap();
        assert_eq!(
            after.pending_refresh[&source_hash].token.refresh_token,
            "rotated"
        );
        assert!(after.requires_pending_verification(after.slot(&id).unwrap()));
        let blocked_run = prepare_run(&paths, &store, RunTarget::Alias(&id));
        assert!(
            matches!(blocked_run, Err(CoreError::PreflightBlocked { message, .. }) if message.contains("pending unverified refresh"))
        );
        let retry = Runner(|dir: &Path| {
            let input = read_isolated_token(dir)?.unwrap();
            assert_eq!(input.token.refresh_token, "rotated");
            write_refresh(dir, None)
        });
        verify_with(&paths, &id, &retry, &UserInfo(verified)).unwrap();
        let verified = store.load().unwrap();
        assert!(verified.pending_refresh.is_empty());
        assert_eq!(
            verified
                .slot(&id)
                .unwrap()
                .token_payload
                .token
                .refresh_token,
            "rotated"
        );
    }
}

#[test]
fn harvests_rotation_if_runner_fails_or_panics_after_writing() {
    for panic_after_write in [false, true] {
        let (_dir, paths) = fixture();
        let store = AgyStore::new(&paths);
        let original = token("old-refresh", Some(JWT));
        let source_hash = refresh_hash(&original);
        register_fixture(&store, &original, "account");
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
            "old-refresh"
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
    register_fixture(&store, &original, "Verified account");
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
                    codex_owner: None,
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
    #[cfg(windows)]
    assert!(error.to_string().contains("retry account removal"));
    #[cfg(unix)]
    {
        // Unix validates both native file layouts before the first deletion.
        assert!(matches!(error, CoreError::PreflightBlocked { .. }));
        assert!(error.to_string().contains("Expected a regular file"));
    }
    assert!(token_path.is_dir());
    #[cfg(unix)]
    for home in [&legacy, &old_alias, &unrelated] {
        assert!(home.join(TOKEN_PATH).is_file());
    }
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
    register_fixture(&store, &token("original", Some(JWT)), "account");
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
    for (response, challenge) in [
        (
            "invalid_grant. Visit https://accounts.google.com/appeal?state=fixture-secret",
            true,
        ),
        ("invalid_grant. Verify your identity to continue.", true),
        ("invalid_grant", false),
    ] {
        let (dir, paths) = fixture();
        let store = AgyStore::new(&paths);
        let original = token("original", None);
        let source = dir.path().join("import-token.json");
        fs::write(&source, encode_json(&original).unwrap()).unwrap();
        import(&paths, &source, Some("account")).unwrap();
        let mut vault = store.load().unwrap();
        let id = vault.credentials[0].credential_id.clone();
        assert_eq!(vault.credentials[0].health, CredentialHealth::Unverified);
        let binary = mock_program(dir.path(), "agy");
        let runner = NativeAgyRunner { binary: &binary };
        fs::write(dir.path().join("refresh-error.txt"), response).unwrap();
        vault.accounts[0].status = AccountStatus::Ok;
        store.save(&vault).unwrap();
        if challenge {
            let error = runner.refresh(dir.path()).unwrap_err();
            assert_eq!(
                account_action_details(&error).unwrap(),
                &json!({"reason":"action_required"})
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
        } else {
            let error = verify_with(&paths, "account", &runner, &UserInfo(verified)).unwrap_err();
            assert!(matches!(error, CoreError::CredentialInvalid(_)));
            vault = store.load().unwrap();
            assert_eq!(vault.slot(&id).unwrap().health, CredentialHealth::Revoked);
            assert_eq!(vault.accounts[0].status, AccountStatus::Revoked);
        }
        assert!(store.acquire_grant(&original).is_err());
    }
}

const RUN_MOCK: &str = r####"
use std::{env, fs, path::PathBuf, process};

fn main() {
    let base = env::current_exe().unwrap().parent().unwrap().to_path_buf();
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().is_some_and(|arg|arg=="--version") {
        println!("{}", if cfg!(windows) { "1.6.0" } else { "1.5.27" });
        return;
    }
    if args.first().is_some_and(|arg|arg=="helper") {
        let mut held = None::<fs::File>;
        #[cfg(target_os="linux")]
        if args[1] == "orphan-zero-close" {
            extern "C" { fn close(fd:i32)->i32; }
            for fd in 0..4096 { unsafe{close(fd);} }
        }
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
        let token = PathBuf::from(dir).join(if cfg!(windows) {
            "antigravity-cli/antigravity-oauth-token-unified"
        } else {
            "antigravity-cli/antigravity-oauth-token"
        });
        let raw = fs::read_to_string(&token).unwrap();
        if args.get(1).is_some_and(|mode| matches!(mode.as_str(), "natural-zero"|"orphan-zero"|"orphan-zero-close")) {
            // Positive root exit with unchanged original grant; an optional
            // helper remains in the supervisor's private process scope.
        } else if base.join("strip-metadata").exists() {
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
        if let Some(mode) = args.get(1).filter(|mode|matches!(mode.as_str(),"linger"|"orphan"|"detach"|"detach-close"|"orphan-zero"|"orphan-zero-close")) {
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
    if args.get(1).is_some_and(|mode| matches!(mode.as_str(), "natural-zero"|"orphan-zero"|"orphan-zero-close")) {
        process::exit(0);
    }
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

#[cfg(windows)]
#[test]
fn previous_windows_alias_layout_blocks_before_new_profile_or_child() {
    let (temp, paths) = fixture();
    let store = AgyStore::new(&paths);
    save_fixture(&store, &token("original", Some(JWT)), "saved");
    let vault = store.load().unwrap();
    let (account, slot) = vault.resolve_switch_target("saved").unwrap();
    let legacy = paths
        .agy_homes_dir()
        .join(legacy_home_name(slot.alias(account), &account.sub));
    let previous = legacy.join("antigravity-cli/antigravity-oauth-token");
    atomic_write(&previous, b"synthetic-previous-layout-not-a-credential").unwrap();
    let managed = paths
        .agy_homes_dir()
        .join(managed_home_name(&slot.credential_id));
    let fake = mock_program(temp.path(), "agy");
    let result = run(
        &paths,
        RunTarget::Alias("saved"),
        false,
        &[fake.into_os_string()],
    );
    assert!(matches!(result, Err(CoreError::PreflightBlocked { .. })));
    assert!(!managed.exists());
    assert!(!temp.path().join("run-log.txt").exists());
    assert_eq!(
        fs::read(previous).unwrap(),
        b"synthetic-previous-layout-not-a-credential"
    );
}

#[test]
fn run_injects_the_isolated_gemini_dir_binds_jobs_and_persists_rotations() {
    let (dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    register_fixture(&store, &confirmed_consumer_token("original"), "saved");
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
    assert_eq!(
        force,
        std::env::var("AGY_CLI_FORCE_FILE_TOKEN_STORAGE").unwrap_or_else(|_| "-".into())
    );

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
    register_fixture(&store, &token("original", Some(JWT)), "saved");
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
    register_fixture(&store, &confirmed_consumer_token("original"), "saved");
    let vault = store.load().unwrap();
    let id = vault.credentials[0].credential_id.clone();
    let sub = vault.accounts[0].sub.clone();
    let home = paths.agy_homes_dir().join(super::managed_home_name(&id));
    let binding =
        |provider, credential_id: Option<String>, sub: Option<String>, home_dir: String| {
            JobBinding {
                job_id: "job".into(),
                provider,
                codex_owner: None,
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
fn business_metadata_survives_independent_import_and_verification() {
    let (dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let business = business_token("original");
    let source = dir.path().join("business.json");
    fs::write(&source, encode_json(&business).unwrap()).unwrap();
    import(&paths, &source, Some("work")).unwrap();
    let id = store.load().unwrap().credentials[0].credential_id.clone();
    assert!(store.load().unwrap().credentials[0].token_payload == business);

    register_fixture(&store, &business, "work");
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
    register_fixture(&store, &business_token("original"), "work");
    let id = store.load().unwrap().credentials[0].credential_id.clone();
    fs::write(dir.path().join("strip-metadata"), "").unwrap();
    let binary = mock_program(dir.path(), "agy");
    let args = [binary.into_os_string(), OsString::from("login")];
    let result = run(&paths, RunTarget::Alias("work"), false, &args).unwrap();
    assert_eq!(result.exit_code, 37);
    assert!(result.token_persistence_error.is_some());
    assert!(result.binding_error.is_some());
    let vault = store.load().unwrap();
    let token = &vault.slot(&id).unwrap().token_payload;
    assert_eq!(token.token.refresh_token, "original");
    assert!(token.is_business());
    assert_eq!(token.project_id.as_deref(), Some(PROJECT));
    assert_eq!(token.location.as_deref(), Some(LOCATION));
    assert_eq!(token.extra["future_flag"], json!({"nested": [1, 2]}));
    assert_eq!(
        vault.pending_refresh[&refresh_hash(token)]
            .token
            .refresh_token,
        "rotated"
    );
    assert!(vault.requires_pending_verification(vault.slot(&id).unwrap()));
    // The actual child no longer owns the run marker, so verification can
    // positively establish the new grant and recover the original slot's route.
    assert!(!paths
        .agy_homes_dir()
        .join(managed_home_name(&id))
        .join(RUN_PENDING)
        .exists());
    verify_with(
        &paths,
        &id,
        &Runner(|dir: &Path| write_refresh(dir, None)),
        &UserInfo(verified),
    )
    .unwrap();
    let verified_vault = store.load().unwrap();
    let token = &verified_vault.slot(&id).unwrap().token_payload;
    assert_eq!(token.token.refresh_token, "rotated");
    assert_eq!(token.project_id.as_deref(), Some(PROJECT));
    assert_eq!(token.location.as_deref(), Some(LOCATION));
    assert!(verified_vault.pending_refresh.is_empty());
}

#[test]
fn rotation_keeps_business_metadata_when_userinfo_fails_and_agy_omits_it() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let business = business_token("original");
    let source_hash = refresh_hash(&business);
    register_fixture(&store, &business, "work");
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
    for (token, refresh) in [
        (&vault.pending_refresh[&source_hash], "rotated"),
        (&vault.slot(&id).unwrap().token_payload, "original"),
    ] {
        assert_eq!(token.token.refresh_token, refresh);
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
    register_fixture(&store, &token("fixture-refresh", Some(JWT)), "work");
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
    fs::create_dir_all(src.codex_accounts_root.parent().unwrap()).unwrap();
    fs::create_dir_all(dest.codex_accounts_root.parent().unwrap()).unwrap();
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
    register_fixture(&store, &token("basic", Some(JWT)), "personal");
    let mut gcp = gcp_token("project");
    gcp.id_token = None;
    register_fixture(&store, &gcp, "cloud");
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
    register_fixture(&store, &gcp_token("before"), "cloud");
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
    for (mode, expected, direct) in [("linger", 124, false), ("orphan", 37, true)] {
        let (temp, paths) = fixture();
        let binary = mock_program(temp.path(), "agy");
        let store = AgyStore::new(&paths);
        register_fixture(&store, &confirmed_consumer_token("original"), "work");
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
        assert!(store
            .acquire_grant(&confirmed_consumer_token("original"))
            .is_err());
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
    for mode in ["detach", "detach-close"] {
        let original = format!("original-{mode}");
        let rotated = format!("rotated-{mode}");
        register_fixture(&store, &confirmed_consumer_token(&original), "work");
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
            original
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
            rotated
        );
        // Use another synthetic slot for the next rotation.
        remove(&paths, "work").unwrap();
    }
}

#[test]
fn native_reauthorization_updates_only_exact_verified_route_and_preserves_active_old_grant() {
    let (_temp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let mut original = token("old-fixture", Some(JWT));
    original.auth_method = Some(AuthMethod::Consumer);
    save_fixture(&store, &original, "personal");
    let mut vault = store.load().unwrap();
    let id = vault.credentials[0].credential_id.clone();
    let raw = encode_json(&original).unwrap();
    vault.active = Some(ActiveAgyRecord::new(&vault.credentials[0], &original, &raw));
    store.save(&vault).unwrap();
    let login = |candidate: &AgyOAuthTokenFile| {
        let _lock = store.lock_clear().unwrap();
        login_with(
            &store,
            "personal",
            true,
            &Runner(|dir: &Path| write_isolated_token(dir, candidate)),
        )
    };
    let wrong = gcp_token("wrong-route");
    assert!(matches!(
        login(&wrong),
        Err(CoreError::CredentialInvalid(_))
    ));
    assert_eq!(
        store.load().unwrap().credentials[0].refresh_hash,
        refresh_hash(&original)
    );
    let mut fresh = original.clone();
    fresh.token.refresh_token = "fresh-fixture".into();
    assert!(matches!(
        login_with_guard(
            &store,
            "personal",
            true,
            &Runner(|_: &Path| panic!("must not start native login when guarded")),
            |_, _| Err(CoreError::blocked("still active"))
        ),
        Err(CoreError::PreflightBlocked { .. })
    ));
    let result = login(&fresh).unwrap();
    assert_eq!(result.alias, "personal");
    let vault = store.load().unwrap();
    assert_eq!(vault.credentials.len(), 1);
    assert_eq!(vault.credentials[0].credential_id, id);
    assert_eq!(vault.credentials[0].refresh_hash, refresh_hash(&fresh));
    assert_eq!(
        vault.active.as_ref().unwrap().backed_up_refresh_hash,
        refresh_hash(&original)
    );
    let rows = account_entries(&vault, Some(raw));
    assert!(rows[0].active);
    assert_eq!(rows[0].reauth_pending, Some(true));
    assert_eq!(
        rows[0].login_save_state,
        Some(acct_protocol::LoginSaveState::PendingReauth)
    );
    assert_eq!(rows[0].reauth_identity.as_deref(), Some(id.as_str()));
    assert!(rows[0].quota_identity.is_none());
}

#[test]
fn reauthorization_identity_is_independent_of_revoked_quota_and_ambiguous_aliases() {
    let (_temp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = business_token("revoked-fixture");
    save_fixture(&store, &original, "work");
    let mut vault = store.load().unwrap();
    let id = vault.credentials[0].credential_id.clone();
    let raw = encode_json(&original).unwrap();
    vault.revoke_slot(&id).unwrap();
    for live in [None, Some(raw.clone())] {
        let rows = account_entries(&vault, live);
        let row = rows.iter().find(|row| row.alias == "work").unwrap();
        assert_eq!(row.reauth_identity.as_deref(), Some(id.as_str()));
        assert!(row.quota_identity.is_none());
        assert_eq!(row.auth_method.as_deref(), original.auth_method_str());
        assert_eq!(row.project_id, original.project_id);
    }

    // The same exact revoked slot can be newly authorized without creating a
    // second slot, changing the identity, or requiring an old quota result.
    store.save(&vault).unwrap();
    let fresh = business_token("reauthorized-fixture");
    let result = {
        let _lock = store.lock_clear().unwrap();
        login_with(
            &store,
            "work",
            true,
            &Runner(|dir: &Path| write_isolated_token(dir, &fresh)),
        )
    };
    assert!(result.is_ok());
    let mut vault = store.load().unwrap();
    assert_eq!(vault.credentials.len(), 1);
    let rows = account_entries(&vault, None);
    assert_eq!(rows[0].reauth_identity.as_deref(), Some(id.as_str()));
    assert_eq!(rows[0].quota_identity.as_deref(), Some(id.as_str()));
    assert_eq!(
        vault.credentials[0].token_payload.project_id,
        original.project_id
    );
    assert_ne!(vault.credentials[0].health, CredentialHealth::Revoked);

    // Same alias with two exact grants: quota can select its preferred slot,
    // but the alias alone cannot prove which slot to reauthorize.
    let sibling = business_token("sibling-fixture");
    vault.add_slot(
        &vault.accounts[0].sub.clone(),
        sibling,
        CredentialSource::NativeAgyLogin,
    );
    let rows = account_entries(&vault, None);
    assert_eq!(rows.len(), 1);
    assert!(rows[0].reauth_identity.is_none());
    assert!(rows[0].quota_identity.is_some());
    assert!(matches!(
        reauth_slot(&vault, "work"),
        Err(CoreError::PreflightBlocked { .. })
    ));

    vault.credentials.truncate(1);
    vault.accounts[0].disabled = true;
    assert!(account_entries(&vault, None)[0].reauth_identity.is_none());
    vault.accounts[0].disabled = false;
    vault.credentials[0].token_payload.auth_method = None;
    assert!(account_entries(&vault, None)[0].reauth_identity.is_none());
}

#[test]
fn shared_live_grant_blocks_isolated_run_before_child_or_home_creation() {
    let (temp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = token("original", Some(JWT));
    save_fixture(&store, &original, "saved");
    let id = store.load().unwrap().credentials[0].credential_id.clone();
    let fake = mock_program(temp.path(), "agy");
    let result = run_configured(
        &paths,
        RunTarget::Alias("saved"),
        false,
        &[fake.into_os_string()],
        None,
        |_| Ok(Some(encode_json(&original).unwrap())),
    );
    assert!(matches!(result, Err(CoreError::PreflightBlocked { .. })));
    assert!(!paths.agy_homes_dir().join(managed_home_name(&id)).exists());
    assert!(!temp.path().join("run-log.txt").exists());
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

#[test]
fn multi_account_import_rejects_single_alias_before_save() {
    let (dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let source = dir.path().join("tools-array.json");
    fs::write(
        &source,
        encode_json(&json!([
            {"email":"one@example.test","refresh_token":"one-fake"},
            {"email":"two@example.test","refresh_token":"two-fake"}
        ]))
        .unwrap(),
    )
    .unwrap();
    let before = store.load().unwrap().credentials;
    let e = import(&paths, &source, Some("single")).unwrap_err();
    assert!(matches!(e, CoreError::InvalidArgs(_)), "{e:?}");
    assert_eq!(store.load().unwrap().credentials, before);
    assert!(import(&paths, &source, None).is_ok());
    assert_eq!(store.load().unwrap().credentials.len(), 2);
}

#[test]
fn shared_capture_refuses_isolated_verify_and_run_before_native() {
    let (temp, paths) = fixture();
    let store = AgyStore::new(&paths);
    save_fixture(&store, &token("shared-fake", Some(JWT)), "work");
    let before = store.load().unwrap();
    let runner = Runner(|_: &Path| panic!("must not refresh a shared grant"));
    assert!(matches!(
        verify_with(&paths, "work", &runner, &UserInfo(verified)),
        Err(CoreError::PreflightBlocked { .. })
    ));
    let binary = mock_program(temp.path(), "agy");
    assert!(matches!(
        run(
            &paths,
            RunTarget::Alias("work"),
            false,
            &[binary.into_os_string()]
        ),
        Err(CoreError::PreflightBlocked { .. })
    ));
    assert!(store.load().unwrap().active == before.active);
    assert_eq!(store.load().unwrap().credentials, before.credentials);
}

#[test]
fn import_receipt_keeps_literal_aliases_including_commas() {
    let (dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let single = dir.path().join("single.json");
    fs::write(&single, encode_json(&token("one-fake", Some(JWT))).unwrap()).unwrap();
    let result = import(&paths, &single, Some("a, b")).unwrap();
    assert_eq!(result.imported_aliases, Some(vec!["a, b".into()]));
    let multi = dir.path().join("multiple.json");
    fs::write(
        &multi,
        encode_json(&json!([
            {"email":EMAIL,"refresh_token":"one-fake"},
            {"email":"other@example.test","refresh_token":"other-fake"}
        ]))
        .unwrap(),
    )
    .unwrap();
    let result = import(&paths, &multi, None).unwrap();
    let aliases = result.imported_aliases.unwrap();
    assert_eq!(aliases.len(), 2);
    assert!(aliases.iter().any(|a| a == "a, b"));
    assert!(aliases
        .iter()
        .any(|alias| store.load().unwrap().resolve_account(alias).is_ok()));
    assert_eq!(result.alias, aliases.join(", "));
}

#[test]
fn duplicate_grant_different_slot_refuses_verify_and_run() {
    let (temp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = token("shared-grant", Some(JWT));
    save_fixture(&store, &original, "native");
    let mut duplicate = token("shared-grant", Some("h.eyJzdWIiOiI0NTYifQ.s"));
    duplicate.id_token_email = "other@example.test".into();
    register_fixture(&store, &duplicate, "other");
    let before = store.load().unwrap();
    assert_eq!(before.credentials.len(), 2);
    assert_ne!(
        before.credentials[0].credential_id,
        before.credentials[1].credential_id
    );
    let raw = encode_json(&original).unwrap();
    let runner = Runner(|_: &Path| panic!("duplicate grant must not refresh"));
    assert!(matches!(
        verify_with_active(&paths, "other", &runner, &UserInfo(verified), |_| Ok(Some(
            raw.clone()
        ))),
        Err(CoreError::PreflightBlocked { .. })
    ));
    let fake = mock_program(temp.path(), "agy");
    assert!(matches!(
        run_configured(
            &paths,
            RunTarget::Alias("other"),
            false,
            &[fake.into_os_string()],
            None,
            |_| Ok(Some(raw))
        ),
        Err(CoreError::PreflightBlocked { .. })
    ));
    assert!(!temp.path().join("run-log.txt").exists());
    assert_eq!(store.load().unwrap().credentials, before.credentials);
}

#[test]
fn selected_project_login_rejects_wrong_or_incomplete_native_results_before_saving() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let mut original = token("fixture-consumer", Some(JWT));
    original.auth_method = Some(AuthMethod::Consumer);
    register_fixture(&store, &original, "subscription");
    let gcp = gcp_token("fixture-project");
    let billing = AgyLoginBilling::Gcp {
        project_id: PROJECT.into(),
        location: Some("global".into()),
    };
    let mut consumer = original.clone();
    consumer.token.refresh_token = "fixture-wrong-consumer".into();
    let mut missing_method = gcp.clone();
    missing_method.auth_method = None;
    let mut wrong_project = gcp.clone();
    wrong_project.project_id = Some("other-project".into());
    let mut missing_project = gcp.clone();
    missing_project.project_id = None;
    let mut wrong_region = gcp.clone();
    wrong_region.extra.insert("region".into(), json!("us"));
    let mut missing_region = gcp.clone();
    missing_region.extra.remove("region");
    for candidate in [
        consumer,
        missing_method,
        wrong_project,
        missing_project,
        wrong_region,
        missing_region,
    ] {
        let _lock = store.lock_clear().unwrap();
        let before = store.load().unwrap();
        let result = login_with_guard_bound(
            &store,
            "cloud",
            false,
            &Runner(|dir: &Path| write_isolated_token(dir, &candidate)),
            Some(&billing),
            None,
            |_, _| Ok(None),
        );
        assert!(
            matches!(result, Err(CoreError::PreflightBlocked{ details: Some(d), .. })
            if d["reason"] == "agy_login_billing_mismatch")
        );
        assert_eq!(
            encode_json(&before).unwrap(),
            encode_json(&store.load().unwrap()).unwrap()
        );
    }
    let result = {
        let _lock = store.lock_clear().unwrap();
        login_with_guard_bound(
            &store,
            "cloud",
            false,
            &Runner(|dir: &Path| write_isolated_token(dir, &gcp)),
            Some(&billing),
            None,
            |_, _| Ok(None),
        )
        .unwrap()
    };
    let vault = store.load().unwrap();
    assert_eq!(vault.credentials.len(), 2);
    assert!(vault
        .credentials
        .iter()
        .any(|s| s.refresh_hash == refresh_hash(&original)));
    let receipt_id = result.login_identity.as_deref().unwrap();
    let row = account_entries(&vault, None)
        .into_iter()
        .find(|row| row.alias == "cloud")
        .unwrap();
    assert_eq!(row.reauth_identity.as_deref(), Some(receipt_id));
    assert_eq!(row.project_id.as_deref(), Some(PROJECT));
    assert_eq!(row.location.as_deref(), Some("global"));
}

#[test]
fn bound_agy_login_requires_a_new_alias_or_the_original_exact_saved_slot() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = gcp_token("fixture-original-project");
    register_fixture(&store, &original, "cloud");
    let old_id = store.load().unwrap().credentials[0].credential_id.clone();
    let billing = AgyLoginBilling::Gcp {
        project_id: PROJECT.into(),
        location: Some("global".into()),
    };
    let wrong_id = new_credential_id();
    for wanted in [None, Some(wrong_id.as_str())] {
        let _lock = store.lock_clear().unwrap();
        let result = login_with_guard_bound(
            &store,
            "cloud",
            false,
            &Runner(|_: &Path| panic!("must not start a provider with stale account selection")),
            Some(&billing),
            wanted,
            |_, _| Ok(None),
        );
        assert!(
            matches!(result, Err(CoreError::PreflightBlocked{ details: Some(d), .. })
            if d["reason"]=="agy_login_selection_changed")
        );
    }
    let fresh = gcp_token("fixture-reauthorized-project");
    let _lock = store.lock_clear().unwrap();
    let result = login_with_guard_bound(
        &store,
        "cloud",
        false,
        &Runner(|dir: &Path| write_isolated_token(dir, &fresh)),
        Some(&billing),
        Some(&old_id),
        |_, _| Ok(None),
    )
    .unwrap();
    assert_eq!(result.login_identity.as_deref(), Some(old_id.as_str()));
    assert_eq!(store.load().unwrap().credentials.len(), 1);
    assert_eq!(
        store.load().unwrap().credentials[0].refresh_hash,
        refresh_hash(&fresh)
    );
}

#[test]
fn subscription_selection_never_guesses_missing_auth_method_or_saves_gcp() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let billing = AgyLoginBilling::Subscription;
    let unknown = token("fixture-unspecified", Some(JWT));
    let gcp = gcp_token("fixture-gcp");
    for candidate in [unknown.clone(), gcp] {
        let _lock = store.lock_clear().unwrap();
        let result = login_with_guard_bound(
            &store,
            "consumer",
            true,
            &Runner(|dir: &Path| write_isolated_token(dir, &candidate)),
            Some(&billing),
            None,
            |_, _| Ok(None),
        );
        assert!(
            matches!(result, Err(CoreError::PreflightBlocked{ details: Some(d), .. })
            if d["reason"]=="agy_login_billing_mismatch")
        );
        assert!(store.load().unwrap().credentials.is_empty());
    }
    let mut explicit = unknown;
    explicit.auth_method = Some(AuthMethod::Consumer);
    let _lock = store.lock_clear().unwrap();
    let receipt = login_with_guard_bound(
        &store,
        "consumer",
        true,
        &Runner(|dir: &Path| write_isolated_token(dir, &explicit)),
        Some(&billing),
        None,
        |_, _| Ok(None),
    )
    .unwrap();
    assert!(receipt.login_identity.is_some());
}

#[test]
fn project_onboarding_uses_only_the_isolated_tui_without_shared_server_or_adc() {
    let (dir, _paths) = fixture();
    let command = project_login_command(Path::new("fixture-agy"), dir.path());
    let args: Vec<_> = command.get_args().collect();
    assert_eq!(
        args,
        [
            gemini_flag(dir.path()).as_os_str(),
            OsStr::new("--no-server")
        ]
    );
    assert_eq!(command.get_current_dir(), Some(dir.path()));
    for key in [
        "AGY_ADC_AUTH",
        "GEMINI_API_KEY",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GOOGLE_GEMINI_BASE_URL",
    ] {
        assert!(command
            .get_envs()
            .any(|(name, value)| name == key && value.is_none()));
    }
    let billing = AgyLoginBilling::Gcp {
        project_id: PROJECT.into(),
        location: None,
    };
    assert!(matches!(validate_login_selection(true,Some(&billing),None),
        Err(CoreError::PreflightBlocked{details:Some(d),..}) if d["reason"]=="agy_login_terminal_required"));
}

#[test]
fn explicit_agy_login_does_not_adopt_a_shared_or_pending_refresh_grant() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let billing = AgyLoginBilling::Gcp {
        project_id: PROJECT.into(),
        location: Some("global".into()),
    };
    let gcp = gcp_token("fixture-shared");
    let hash = refresh_hash(&gcp);
    let _lock = store.lock_clear().unwrap();
    for values in [(Some(hash.clone()), None), (None, Some(hash.clone()))] {
        let count = Cell::new(0);
        let probe = || {
            let n = count.get();
            count.set(n + 1);
            Ok(if n == 0 {
                values.0.clone()
            } else {
                values.1.clone()
            })
        };
        let result = login_with_checks(
            &store,
            "new",
            false,
            &Runner(|dir: &Path| write_isolated_token(dir, &gcp)),
            AgyLoginSelection {
                manual_code: false,
                billing: Some(&billing),
                expected_identity: None,
                region_from: None,
                attempt: None,
                ambient_hash: &probe,
            },
            |_, _| Ok(None),
        );
        assert!(
            matches!(result, Err(CoreError::PreflightBlocked{details:Some(d),..}) if d["reason"]=="agy_login_grant_overlap")
        );
        assert_eq!(count.get(), 2);
        assert!(store.load().unwrap().credentials.is_empty());
    }
    let unavailable = || Err(CoreError::AgyCredentialSessionUnavailable);
    assert!(matches!(
        login_with_checks(
            &store,
            "new",
            false,
            &Runner(|_: &Path| panic!("no launch if shared source cannot be checked")),
            AgyLoginSelection {
                manual_code: false,
                billing: Some(&billing),
                expected_identity: None,
                region_from: None,
                attempt: None,
                ambient_hash: &unavailable
            },
            |_, _| Ok(None)
        ),
        Err(CoreError::AgyCredentialSessionUnavailable)
    ));
    let mut vault = store.load().unwrap();
    vault
        .pending_refresh
        .insert("synthetic-previous-grant".into(), gcp.clone());
    store.save(&vault).unwrap();
    let result = login_with_guard_bound(
        &store,
        "new",
        false,
        &Runner(|dir: &Path| write_isolated_token(dir, &gcp)),
        Some(&billing),
        None,
        |_, _| Ok(None),
    );
    assert!(
        matches!(result, Err(CoreError::PreflightBlocked{details:Some(d),..}) if d["reason"]=="agy_login_grant_overlap")
    );
    assert!(store.load().unwrap().credentials.is_empty());
}

#[test]
fn explicit_receipt_refuses_conflicting_native_login_files_and_dual_region_fields() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let billing = AgyLoginBilling::Gcp {
        project_id: PROJECT.into(),
        location: Some("global".into()),
    };
    let a = gcp_token("source-one");
    let b = gcp_token("source-two");
    let mut contradictory = a.clone();
    contradictory.location = Some("global".into());
    contradictory.extra.insert("region".into(), json!("us"));
    for (first, second) in [(a.clone(), b), (contradictory, a.clone())] {
        let _lock = store.lock_clear().unwrap();
        let result = login_with_guard_bound(
            &store,
            "cloud",
            false,
            &Runner(|dir: &Path| {
                write_isolated_token(dir, &first)?;
                atomic_write(&dir.join(JETSKI_TOKEN_PATH), &encode_json(&second)?)
            }),
            Some(&billing),
            None,
            |_, _| Ok(None),
        );
        assert!(
            matches!(result,Err(CoreError::PreflightBlocked{details:Some(d),..}) if d["reason"]=="agy_login_billing_mismatch")
        );
        assert!(store.load().unwrap().credentials.is_empty());
    }
    // Two compatible snapshots of the same grant are not automatically
    // treated as two different authorizations.
    let _lock = store.lock_clear().unwrap();
    let result = login_with_guard_bound(
        &store,
        "cloud",
        false,
        &Runner(|dir: &Path| {
            write_isolated_token(dir, &a)?;
            atomic_write(&dir.join(JETSKI_TOKEN_PATH), &encode_json(&a)?)
        }),
        Some(&billing),
        None,
        |_, _| Ok(None),
    )
    .unwrap();
    assert!(result.login_identity.is_some());
}

#[test]
fn explicit_ambient_source_selection_never_ignores_the_second_native_file() {
    let (_dir, paths) = fixture();
    let a = gcp_token("first-ambient");
    let b = gcp_token("second-ambient");
    let home = paths.gemini_dir();
    atomic_write(&home.join(TOKEN_PATH), &encode_json(&a).unwrap()).unwrap();
    atomic_write(&home.join(JETSKI_TOKEN_PATH), &encode_json(&b).unwrap()).unwrap();
    let result =
        explicit_login_sources(&home).and_then(super::super::windows::select_active_sources);
    assert!(matches!(result, Err(CoreError::PreflightBlocked { .. })));
    #[cfg(unix)]
    assert!(read_explicit_ambient_token(&paths).is_err());
    atomic_write(&home.join(JETSKI_TOKEN_PATH), &encode_json(&a).unwrap()).unwrap();
    let raw = super::super::windows::select_active_sources(explicit_login_sources(&home).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(
        refresh_hash(&parse_cli_token(&raw).unwrap()),
        refresh_hash(&a)
    );
}

#[test]
fn region_change_keeps_original_grant_and_records_only_the_exact_successful_attempt() {
    let (_tmp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = gcp_token("fixture-region-original");
    register_fixture(&store, &original, "cloud-global");
    // Keep the original active bookkeeping intact as well as its saved grant.
    {
        let _lock = store.lock_clear().unwrap();
        let mut vault = store.load().unwrap();
        vault.active = Some(ActiveAgyRecord::new(
            &vault.credentials[0],
            &original,
            &encode_json(&original).unwrap(),
        ));
        store.save(&vault).unwrap();
    }
    let before = store.load().unwrap();
    let source = before.credentials[0].credential_id.clone();
    let attempt = new_credential_id();
    let billing = AgyLoginBilling::Gcp {
        project_id: PROJECT.into(),
        location: Some("EU".into()),
    };
    let mut candidate = gcp_token("fixture-region-eu");
    candidate.extra.insert("region".into(), json!("eu"));
    let outcome = {
        let _lock = store.lock_clear().unwrap();
        login_with_checks(
            &store,
            "cloud-eu",
            false,
            &Runner(|dir: &Path| write_isolated_token(dir, &candidate)),
            AgyLoginSelection {
                manual_code: false,
                billing: Some(&billing),
                expected_identity: None,
                region_from: Some(&source),
                attempt: Some(&attempt),
                ambient_hash: &|| Ok(None),
            },
            |_, _| panic!("new independent region must not reauthorize the old active slot"),
        )
        .unwrap()
    };
    let after = store.load().unwrap();
    let new_id = outcome.login_identity.as_deref().unwrap();
    assert_ne!(new_id, source);
    assert_eq!(after.credentials.len(), 2);
    assert_eq!(after.slot(&source).unwrap(), &before.credentials[0]);
    assert!(after.active == before.active);
    assert_eq!(after.slot(new_id).unwrap().token_payload, candidate);
    let rows = account_entries(&after, None);
    for (alias, expected_id, region) in [
        ("cloud-global", source.as_str(), "global"),
        ("cloud-eu", new_id, "eu"),
    ] {
        let row = rows.iter().find(|r| r.alias == alias).unwrap();
        assert_eq!(row.reauth_identity.as_deref(), Some(expected_id));
        assert_eq!(row.project_id.as_deref(), Some(PROJECT));
        assert_eq!(row.location.as_deref(), Some(region));
        let account = after.select_account(alias).unwrap();
        assert_eq!(
            after
                .resolve_slot(alias, &account.sub)
                .unwrap()
                .credential_id,
            expected_id
        );
    }
    // Exact native active identification uses the distinct refresh grant and
    // rejects a positive, contradictory region instead of relabeling the slot.
    let raw = encode_json(&candidate).unwrap();
    assert_eq!(
        after.active_slot(&raw, &candidate).unwrap().credential_id,
        new_id
    );
    let mut contradictory = candidate.clone();
    contradictory.extra.insert("region".into(), json!("us"));
    let raw = encode_json(&contradictory).unwrap();
    assert!(after.active_slot(&raw, &contradictory).is_none());
    let receipt = login_receipt(&paths, &attempt).unwrap().receipt.unwrap();
    assert_eq!(receipt.attempt, attempt);
    assert_eq!(receipt.alias, "cloud-eu");
    assert_eq!(receipt.credential_identity, new_id);
    assert_eq!(receipt.source_identity.as_deref(), Some(source.as_str()));
    assert!(billing.matches(
        Some(&receipt.auth_method),
        receipt.project_id.as_deref(),
        receipt.location.as_deref()
    ));
    assert!(
        login_coordination::lookup_receipt(&after, &attempt, receipt.saved_at + 900)
            .receipt
            .is_some()
    );
    assert!(
        login_coordination::lookup_receipt(&after, &attempt, receipt.saved_at + 901)
            .receipt
            .is_none()
    );
    assert!(
        login_coordination::lookup_receipt(&after, &attempt, receipt.saved_at - 1)
            .receipt
            .is_none()
    );
    assert!(login_receipt(&paths, &new_credential_id())
        .unwrap()
        .receipt
        .is_none());
    assert!(project_note(&paths, PROJECT, Some("Shared project display note")).is_ok());
    let with_note = store.load().unwrap();
    assert_eq!(with_note.credentials, after.credentials);
    assert!(account_entries(&with_note, None)
        .iter()
        .all(|r| r.project_name.as_deref() == Some("Shared project display note")));
    let wire = serde_json::to_string(&receipt).unwrap();
    assert!(
        !wire.contains("fixture-region")
            && !wire.contains("header.")
            && !wire.contains("old-access")
    );
    let _lock = store.lock_clear().unwrap();
    let denied = login_with_checks(
        &store,
        "other-eu",
        false,
        &Runner(|_: &Path| panic!("reused successful attempt must not launch native login")),
        AgyLoginSelection {
            manual_code: false,
            billing: Some(&billing),
            expected_identity: None,
            region_from: Some(&source),
            attempt: Some(&attempt),
            ambient_hash: &|| Ok(None),
        },
        |_, _| Ok(None),
    );
    assert!(denied.is_err());
}

#[test]
fn region_change_rejects_stale_source_and_mismatched_or_overlapping_native_grants_without_receipt()
{
    let (_tmp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = gcp_token("fixture-source");
    register_fixture(&store, &original, "cloud");
    let source = store.load().unwrap().credentials[0].credential_id.clone();
    let desired = AgyLoginBilling::Gcp {
        project_id: PROJECT.into(),
        location: Some("us".into()),
    };
    let same = AgyLoginBilling::Gcp {
        project_id: PROJECT.into(),
        location: Some("global".into()),
    };
    let different_project = AgyLoginBilling::Gcp {
        project_id: "another-project".into(),
        location: Some("us".into()),
    };
    let stale = new_credential_id();
    for (origin, alias, billing) in [
        (stale.as_str(), "cloud-us", &desired),
        (source.as_str(), "cloud", &desired),
        (source.as_str(), "cloud-us", &same),
        (source.as_str(), "cloud-us", &different_project),
    ] {
        let attempt = new_credential_id();
        {
            let _lock = store.lock_clear().unwrap();
            let error = login_with_checks(
                &store,
                alias,
                false,
                &Runner(|_: &Path| panic!("stale source would launch login")),
                AgyLoginSelection {
                    manual_code: false,
                    billing: Some(billing),
                    expected_identity: None,
                    region_from: Some(origin),
                    attempt: Some(&attempt),
                    ambient_hash: &|| Ok(None),
                },
                |_, _| Ok(None),
            );
            assert!(error.is_err());
        }
        assert!(login_receipt(&paths, &attempt).unwrap().receipt.is_none());
    }
    let mut desired_token = gcp_token("fixture-destination");
    desired_token.extra.insert("region".into(), json!("us"));
    let mut wrong_subject = desired_token.clone();
    wrong_subject.id_token = Some("header.eyJzdWIiOiJvdGhlciJ9.signature".into());
    let mut wrong_project = desired_token.clone();
    wrong_project.project_id = Some("other-project".into());
    let mut wrong_region = desired_token.clone();
    wrong_region.extra.insert("region".into(), json!("eu"));
    let mut wrong_license = desired_token.clone();
    wrong_license.license_type = Some("payg".into());
    let mut missing_license = desired_token.clone();
    missing_license.license_type = None;
    let mut same_grant = desired_token.clone();
    same_grant.token.refresh_token = original.token.refresh_token.clone();
    let before = encode_json(&store.load().unwrap()).unwrap();
    for candidate in [
        wrong_subject,
        wrong_project,
        wrong_region,
        wrong_license,
        missing_license,
        same_grant,
    ] {
        let attempt = new_credential_id();
        {
            let _lock = store.lock_clear().unwrap();
            let error = login_with_checks(
                &store,
                "cloud-us",
                false,
                &Runner(|dir: &Path| write_isolated_token(dir, &candidate)),
                AgyLoginSelection {
                    manual_code: false,
                    billing: Some(&desired),
                    expected_identity: None,
                    region_from: Some(&source),
                    attempt: Some(&attempt),
                    ambient_hash: &|| Ok(None),
                },
                |_, _| Ok(None),
            );
            assert!(error.is_err());
        }
        assert!(login_receipt(&paths, &attempt).unwrap().receipt.is_none());
        assert!(encode_json(&store.load().unwrap()).unwrap() == before);
    }
    let attempt = new_credential_id();
    let hash = refresh_hash(&desired_token);
    {
        let _lock = store.lock_clear().unwrap();
        let error = login_with_checks(
            &store,
            "cloud-us",
            false,
            &Runner(|dir: &Path| write_isolated_token(dir, &desired_token)),
            AgyLoginSelection {
                manual_code: false,
                billing: Some(&desired),
                expected_identity: None,
                region_from: Some(&source),
                attempt: Some(&attempt),
                ambient_hash: &|| Ok(Some(hash.clone())),
            },
            |_, _| Ok(None),
        );
        assert!(error.is_err());
    }
    assert!(login_receipt(&paths, &attempt).unwrap().receipt.is_none());
    assert!(encode_json(&store.load().unwrap()).unwrap() == before);
}

#[test]
fn project_names_are_local_exact_project_notes_and_prefill_never_touches_ambient_config() {
    let (tmp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = gcp_token("fixture-project-note");
    register_fixture(&store, &original, "cloud");
    let before = store.load().unwrap().credentials;
    assert_eq!(
        project_note(&paths, PROJECT, Some("团队项目 A"))
            .unwrap()
            .project_name
            .as_deref(),
        Some("团队项目 A")
    );
    let vault = store.load().unwrap();
    assert_eq!(vault.credentials, before);
    assert_eq!(
        account_entries(&vault, None)[0].project_name.as_deref(),
        Some("团队项目 A")
    );
    assert!(project_note(&paths, "unrelated-project", Some("Wrong")).is_err());
    assert!(project_note(&paths, PROJECT, Some("bad\nlabel")).is_err());
    assert!(project_note(&paths, PROJECT, None)
        .unwrap()
        .project_name
        .is_none());
    assert!(account_entries(&store.load().unwrap(), None)[0]
        .project_name
        .is_none());

    let ambient = paths
        .gemini_dir()
        .join("antigravity-cli")
        .join("settings.json");
    fs::create_dir_all(ambient.parent().unwrap()).unwrap();
    fs::write(&ambient, b"{\"fixture\":true}").unwrap();
    for wanted in [Some("EU"), None] {
        let isolated = tempfile::tempdir_in(tmp.path()).unwrap();
        let billing = AgyLoginBilling::Gcp {
            project_id: PROJECT.into(),
            location: wanted.map(str::to_owned),
        };
        login_coordination::write_project_prefill(isolated.path(), &billing).unwrap();
        let receipt: Value = serde_json::from_slice(
            &fs::read(isolated.path().join("antigravity-cli/settings.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(receipt["gcp"]["project"], PROJECT);
        assert_eq!(receipt["gcp"]["location"].as_str(), wanted.map(|_| "eu"));
        assert_eq!(fs::read(&ambient).unwrap(), b"{\"fixture\":true}");
    }
}

#[test]
fn dual_native_region_conflicts_block_active_binding_and_persisted_token_writeback() {
    let (_tmp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let mut original = gcp_token("region-conflict-original");
    original.extra.insert("region".into(), json!("eu"));
    original.location = Some(" EU ".into());
    register_fixture(&store, &original, "cloud");
    let before = store.load().unwrap();
    let id = before.credentials[0].credential_id.clone();
    let mut contradict = original.clone();
    contradict.location = Some("eu".into());
    contradict.extra.insert("region".into(), json!("us"));
    assert!(!contradict.region_is_consistent());
    assert!(contradict.effective_location().is_none());
    assert!(super::super::windows::select_active_sources([Some(
        encode_json(&contradict).unwrap()
    )])
    .is_err());
    assert!(super::super::windows::select_active_sources([
        Some(encode_json(&original).unwrap()),
        Some(encode_json(&contradict).unwrap())
    ])
    .is_err());
    assert!(original.region_conflicts_with(&contradict));
    assert!(contradict.region_conflicts_with(&original));
    assert!(before
        .active_slot(&encode_json(&contradict).unwrap(), &contradict)
        .is_none());
    // The explicit active bookkeeping path must also reject the same grant.
    let mut vault = before.clone();
    vault.active = Some(ActiveAgyRecord::new(
        &before.credentials[0],
        &original,
        &encode_json(&original).unwrap(),
    ));
    assert!(vault
        .active_slot(&encode_json(&contradict).unwrap(), &contradict)
        .is_none());
    assert!(capture_info(&vault, &contradict, None, false).is_none());
    // A same-grant contradiction cannot update metadata. A new grant is
    // retained only as pending, without overwriting the original route.
    for observed in [contradict.clone(), {
        let mut rotated = contradict.clone();
        rotated.token.refresh_token = "region-conflict-rotated".into();
        rotated
    }] {
        let mut vault = before.clone();
        let changed = refresh_hash(&observed) != refresh_hash(&original);
        let result = vault.record_isolated_token(&id, &original, observed.clone());
        assert_eq!(vault.slot(&id).unwrap().token_payload, original);
        if changed {
            assert!(result.unwrap());
            assert_eq!(vault.pending_refresh[&refresh_hash(&original)], observed);
        } else {
            assert!(matches!(result, Err(CoreError::AgyIdentityMismatch)));
            assert!(vault.pending_refresh.is_empty());
        }
    }
    // The opposite direction (inconsistent saved record) is not normalized
    // silently by the new observation either.
    let mut old_inconsistent = before.clone();
    old_inconsistent.credentials[0].token_payload = contradict.clone();
    assert!(old_inconsistent
        .active_slot(&encode_json(&original).unwrap(), &original)
        .is_none());
    assert!(matches!(
        old_inconsistent.update_token(&id, original.clone()),
        Err(CoreError::AgyIdentityMismatch)
    ));
    // Case differences and missing optional field alone remain compatible.
    let mut valid = original.clone();
    valid.location = None;
    valid.extra.insert("region".into(), json!("EU"));
    assert!(valid.region_is_consistent());
    assert!(before
        .active_slot(&encode_json(&valid).unwrap(), &valid)
        .is_some());
    valid.extra.remove("region");
    let mut updated = before.clone();
    updated
        .record_isolated_token(&id, &original, valid)
        .unwrap();
    assert_eq!(
        updated.credentials[0].token_payload.effective_location(),
        Some("EU")
    );
    // Exercise the actual finish_run persistence boundary using an isolated
    // synthetic RunPlan, without launching a provider or reading live login.
    let plan = prepare_run(&paths, &store, RunTarget::Alias("cloud")).unwrap();
    contradict.token.refresh_token = "region-conflict-child".into();
    write_isolated_token(&plan.dir, &contradict).unwrap();
    let result = finish_run(&store, &plan);
    let after = store.load().unwrap();
    assert_eq!(after.slot(&id).unwrap().token_payload, original);
    #[cfg(unix)]
    {
        // Unix source-selection itself rejects contradictory native fields,
        // so no source is chosen for writeback; the isolated home is retained.
        assert!(result.is_err());
        assert!(after.pending_refresh.is_empty());
    }
    #[cfg(windows)]
    {
        assert!(result.unwrap());
        assert_eq!(after.pending_refresh[&refresh_hash(&original)], contradict);
    }
}

#[test]
fn region_change_requires_all_native_sources_to_agree_with_known_license() {
    let (_tmp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let mut original = gcp_token("source-enterprise");
    original.license_type = Some("enterprise".into());
    register_fixture(&store, &original, "cloud-global");
    let before = store.load().unwrap();
    let source = before.credentials[0].credential_id.clone();
    let route = AgyLoginBilling::Gcp {
        project_id: PROJECT.into(),
        location: Some("eu".into()),
    };
    let mut candidate = gcp_token("new-enterprise");
    candidate.extra.insert("region".into(), json!("eu"));
    candidate.license_type = Some("enterprise".into());
    let mut different = candidate.clone();
    different.license_type = Some("payg".into());
    let mut missing = candidate.clone();
    missing.license_type = None;
    for (first, second) in [
        (candidate.clone(), different.clone()),
        (different.clone(), candidate.clone()),
        (candidate.clone(), missing),
    ] {
        let attempt = new_credential_id();
        let _lock = store.lock_clear().unwrap();
        let result = login_with_checks(
            &store,
            "cloud-eu",
            false,
            &Runner(|dir: &Path| {
                write_isolated_token(dir, &first)?;
                atomic_write(&dir.join(JETSKI_TOKEN_PATH), &encode_json(&second)?)
            }),
            AgyLoginSelection {
                manual_code: false,
                billing: Some(&route),
                expected_identity: None,
                region_from: Some(&source),
                attempt: Some(&attempt),
                ambient_hash: &|| Ok(None),
            },
            |_, _| panic!("region alias must not be reauthorized"),
        );
        assert!(
            matches!(result, Err(CoreError::PreflightBlocked{details:Some(d),..}) if d["reason"]=="agy_login_billing_mismatch")
        );
        assert_eq!(store.load().unwrap().credentials, before.credentials);
        assert!(!store.load().unwrap().login_receipts.contains_key(&attempt));
    }
    let _lock = store.lock_clear().unwrap();
    // An ordinary GCP addition also cannot select one of two explicit,
    // disagreeing license subtypes (even without a known old slot).
    let result = login_with_guard_bound(
        &store,
        "cloud-other",
        false,
        &Runner(|dir: &Path| {
            write_isolated_token(dir, &candidate)?;
            atomic_write(&dir.join(JETSKI_TOKEN_PATH), &encode_json(&different)?)
        }),
        Some(&route),
        None,
        |_, _| Ok(None),
    );
    assert!(
        matches!(result, Err(CoreError::PreflightBlocked{details:Some(d),..}) if d["reason"]=="agy_login_billing_mismatch")
    );
    assert_eq!(store.load().unwrap().credentials, before.credentials);
}

#[test]
fn unix_unified_existing_login_is_saved_byte_exactly_without_touching_markers_and_conflicts_close()
{
    use super::unix_layout::{self as u, UnixLayout};
    let (_tmp, paths) = fixture();
    let dir = paths.gemini_dir();
    let mut live = gcp_token("linux-unified-fixture");
    live.extra.insert("region".into(), json!("eu"));
    let raw = encode_json(&live).unwrap();
    let path = dir.join(UnixLayout::Unified.cli());
    atomic_write(&path, &raw).unwrap();
    let marker = dir.join("antigravity-cli/antigravity-oauth-token-unified-session");
    atomic_write(&marker, b"").unwrap();
    let scope = dir
        .parent()
        .unwrap()
        .join(".config/antigravity/credential-user-scope");
    atomic_write(&scope, b"synthetic-owner-managed-marker").unwrap();
    let sources = u::Sources::read(&dir).unwrap();
    assert_eq!(sources.layout, Some(UnixLayout::Unified));
    let selected = sources.selected().unwrap().unwrap();
    assert_eq!(selected, raw);
    let store = AgyStore::new(&paths);
    #[cfg(unix)]
    {
        // The actual Unix CLI capture/list entrypoints. Unified list is disk-only.
        assert_eq!(read_active_token(&paths).unwrap().unwrap(), raw);
        save(&paths, "cloud-eu").unwrap();
        let entries = list_checked(&paths).unwrap();
        assert!(entries
            .iter()
            .any(|r| r.alias == "cloud-eu" && r.active && r.location.as_deref() == Some("eu")));
    }
    #[cfg(windows)]
    {
        // Portable fixture on Windows exercises the same Unix selection and
        // capture implementation without opening a real Credential Manager.
        save_live(&store, &selected, "cloud-eu").unwrap();
        let rows = account_entries(&store.load().unwrap(), Some(selected));
        assert!(rows
            .iter()
            .any(|r| r.alias == "cloud-eu" && r.active && r.location.as_deref() == Some("eu")));
    }
    let saved = store.load().unwrap();
    assert_eq!(saved.credentials.len(), 1);
    assert_eq!(saved.credentials[0].token_payload, live);
    assert_eq!(fs::read(&path).unwrap(), raw);
    assert_eq!(fs::read(&marker).unwrap(), b"");
    assert_eq!(fs::read(&scope).unwrap(), b"synthetic-owner-managed-marker");
    assert!(!dir.join(UnixLayout::Legacy.cli()).exists());
    // Stage A must not seed a legacy file on 1.6.4 or on any existing unified profile.
    assert!(u::require_legacy_staging(&dir, "1.6.4").is_err());
    assert!(u::require_legacy_staging(&dir, "1.5.27").is_err());
    assert!(u::write_isolated(&dir, UnixLayout::Legacy, &live).is_err());
    assert!(u::read_isolated(&dir, Some(UnixLayout::Legacy)).is_err());
    assert!(u::reject_unified_home(&dir).is_err());
    assert!(!dir.join(UnixLayout::Legacy.cli()).exists());
    let before = store.load().unwrap();
    let conflict = gcp_token("other-grant");
    atomic_write(
        &dir.join(UnixLayout::Unified.desktop()),
        &encode_json(&conflict).unwrap(),
    )
    .unwrap();
    assert!(u::Sources::read(&dir).is_err());
    #[cfg(unix)]
    assert!(save(&paths, "wrong").is_err());
    assert_eq!(store.load().unwrap().credentials, before.credentials);
    // Same-layout desktop and CLI sources of one grant can be read; two
    // distinct layouts remain unconfirmed even if their bytes happen to match.
    atomic_write(&dir.join(UnixLayout::Unified.desktop()), &raw).unwrap();
    assert!(u::Sources::read(&dir).is_ok());
    atomic_write(&dir.join(UnixLayout::Legacy.cli()), &raw).unwrap();
    assert!(u::Sources::read(&dir).is_err());
    assert!(u::choose_layout(&dir, "1.6.4").is_err());
    assert_eq!(fs::read(dir.join(UnixLayout::Legacy.cli())).unwrap(), raw);
}

#[test]
fn unix_stage_a_unknown_version_does_not_guess_and_old_verified_fixture_can_stage() {
    use super::unix_layout::{self as u, UnixLayout};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("native-home");
    assert!(u::require_legacy_staging(&dir, "1.6.0").is_err());
    assert!(u::require_legacy_staging(&dir, "1.6.5").is_err());
    assert!(u::require_legacy_staging(&dir, "1.6.4").is_err());
    assert!(!dir.exists());
    assert_eq!(
        u::choose_layout(&dir, "1.6.4").unwrap(),
        UnixLayout::Unified
    );
    assert!(u::require_legacy_staging(&dir, "1.5.27").is_ok());
    let payload = gcp_token("legacy-fixture");
    u::write_isolated(&dir, UnixLayout::Legacy, &payload).unwrap();
    assert_eq!(
        u::read_isolated(&dir, Some(UnixLayout::Legacy)).unwrap(),
        Some(payload)
    );
    assert!(!dir.join(UnixLayout::Unified.cli()).exists());
}

#[test]
fn direct_capture_rechecks_exact_selected_bytes_before_vault_write() {
    let (_tmp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let raw = encode_json(&gcp_token("synthetic-capture")).unwrap();
    assert!(save_live_with(&store, &raw, "work", || Ok(false)).is_err());
    assert!(store.load().unwrap().credentials.is_empty());
    assert!(save_live_with(&store, &raw, "work", || Ok(true)).is_ok());
    assert_eq!(store.load().unwrap().credentials.len(), 1);
}

struct UnifiedRunner<F>(F);
impl<F: Fn(&Path) -> Result<(), CoreError>> AgyCliRunner for UnifiedRunner<F> {
    fn unix_layout(&self, paths: &Paths) -> Result<UnixLayout, CoreError> {
        unix_layout::choose_layout(&paths.gemini_dir(), "1.6.4")
    }
    fn unix_refresh_layout(&self, paths: &Paths) -> Result<(UnixLayout, bool), CoreError> {
        Ok((self.unix_layout(paths)?, true))
    }
    #[cfg(windows)]
    fn simulate_unix_layout(&self) -> bool {
        true
    }
    fn refresh(&self, dir: &Path) -> Result<(), CoreError> {
        (self.0)(dir)
    }
    fn login(&self, dir: &Path, _json: bool) -> Result<(), CoreError> {
        (self.0)(dir)
    }
    fn login_with_manual_code(
        &self,
        dir: &Path,
        json: bool,
        billing: Option<&AgyLoginBilling>,
        manual_code: bool,
    ) -> Result<(), CoreError> {
        assert!(manual_code && !json);
        assert!(matches!(billing, Some(AgyLoginBilling::Subscription)));
        (self.0)(dir)
    }
}

#[test]
fn unified_verified_isolated_rotation_persists_only_the_selected_grant_and_wrong_layout_stops() {
    let (_tmp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = gcp_token("original-unified-refresh");
    register_fixture(&store, &original, "cloud");
    let before = store.load().unwrap();
    let id = before.credentials[0].credential_id.clone();
    let runner = UnifiedRunner(|dir: &Path| {
        let layout = UnixLayout::Unified;
        let mut t = unix_layout::read_isolated(dir, Some(layout))?.unwrap();
        assert_eq!(t.token.access_token, "");
        assert_eq!(t.token.expiry, EXPIRED);
        assert!(!dir.join(UnixLayout::Legacy.cli()).exists());
        t.token.access_token = "new-access".into();
        t.token.refresh_token = "rotated-unified-refresh".into();
        unix_layout::write_isolated(dir, layout, &t)
    });
    let outcome = verify_with(&paths, &id, &runner, &UserInfo(verified)).unwrap();
    assert_eq!(outcome.verified, Some(true));
    let after = store.load().unwrap();
    assert_eq!(
        after.credentials[0].token_payload.token.refresh_token,
        "rotated-unified-refresh"
    );
    assert_eq!(
        after.credentials[0].token_payload.project_id,
        original.project_id
    );
    assert_eq!(
        after.credentials[0].token_payload.effective_location(),
        original.effective_location()
    );
    assert!(!paths.gemini_dir().exists());
    // A fake native child writes another layout while the expected file
    // remains. Preserve the staged home and do not bind a different grant.
    let wrong = UnifiedRunner(|dir: &Path| {
        let mut t = unix_layout::read_isolated(dir, Some(UnixLayout::Unified))?.unwrap();
        t.token.refresh_token = "wrong-layout-rotation".into();
        atomic_write(&dir.join(UnixLayout::Legacy.cli()), &encode_json(&t)?)
    });
    let failure = verify_with(
        &paths,
        &id,
        &wrong,
        &UserInfo(|_: &str| panic!("unconfirmed layout reached userinfo")),
    );
    assert!(failure.is_err());
    assert_eq!(store.load().unwrap().credentials, after.credentials);
}

#[test]
fn unified_rotation_with_contradicting_route_subject_or_existing_grant_never_replaces_slot() {
    for scenario in ["license", "wif", "foreign-subject", "duplicate-grant"] {
        let (_tmp, paths) = fixture();
        let store = AgyStore::new(&paths);
        let original = business_token("original");
        let source_hash = refresh_hash(&original);
        register_fixture(&store, &original, "account");
        let id = store.load().unwrap().credentials[0].credential_id.clone();
        let sibling = business_token("other-existing-grant");
        register_fixture(&store, &sibling, "other");
        let before = store.load().unwrap();
        let runner = UnifiedRunner(|dir: &Path| {
            let mut written = unix_layout::read_isolated(dir, Some(UnixLayout::Unified))?.unwrap();
            written.token.refresh_token = "unexpected-rotation".into();
            written.token.access_token = "new-access".into();
            match scenario {
                "license" => written.license_type = Some("payg".into()),
                "wif" => written.wif_provider = Some("other-wif".into()),
                "foreign-subject" => {
                    written.id_token = Some("header.eyJzdWIiOiI5OTkifQ.signature".into())
                }
                "duplicate-grant" => {
                    written.token.refresh_token = sibling.token.refresh_token.clone()
                }
                _ => unreachable!(),
            }
            unix_layout::write_isolated(dir, UnixLayout::Unified, &written)
        });
        assert!(
            verify_with(
                &paths,
                &id,
                &runner,
                &UserInfo(|_: &str| panic!("contradicting grant reached userinfo"))
            )
            .is_err(),
            "{scenario}"
        );
        let after = store.load().unwrap();
        assert_eq!(
            after.slot(&id).unwrap().token_payload,
            original,
            "{scenario}"
        );
        assert_eq!(after.credentials.len(), before.credentials.len());
        for slot in before.credentials.iter().filter(|s| s.credential_id != id) {
            assert_eq!(after.slot(&slot.credential_id), Some(slot));
        }
        assert!(after.requires_pending_verification(after.slot(&id).unwrap()));
        assert_ne!(
            refresh_hash(&after.pending_refresh[&source_hash]),
            source_hash
        );
    }
}

#[test]
fn isolated_child_writeback_requires_explicit_subject_and_route_for_a_new_grant() {
    let (_tmp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = business_token("current-grant");
    register_fixture(&store, &original, "account");
    let id = store.load().unwrap().credentials[0].credential_id.clone();
    let sibling = business_token("another-grant");
    register_fixture(&store, &sibling, "another");
    let base = store.load().unwrap();
    for scenario in [
        "confirmed",
        "no-subject",
        "wrong-subject",
        "duplicate",
        "license",
        "wif",
        "no-region",
        "unverified-email",
    ] {
        let mut vault = base.clone();
        let mut written = original.clone();
        written.token.refresh_token = "rotated-grant".into();
        match scenario {
            "confirmed" => {}
            "no-subject" => written.id_token = None,
            "wrong-subject" => {
                written.id_token = Some("header.eyJzdWIiOiI5OTkifQ.signature".into())
            }
            "duplicate" => written.token.refresh_token = sibling.token.refresh_token.clone(),
            "license" => written.license_type = Some("payg".into()),
            "wif" => written.wif_provider = Some("another-wif".into()),
            "no-region" => {
                written.location = None;
                written.extra.remove("region");
            }
            "unverified-email" => written.id_token_email.clear(),
            _ => unreachable!(),
        }
        let pending = vault
            .record_isolated_token(&id, &original, written.clone())
            .unwrap();
        assert_eq!(pending, scenario != "confirmed", "{scenario}");
        assert_eq!(
            vault.pending_refresh[&refresh_hash(&original)],
            written,
            "{scenario}"
        );
        let slot = vault.slot(&id).unwrap();
        assert_eq!(
            slot.token_payload,
            if pending { original.clone() } else { written },
            "{scenario}"
        );
        assert_eq!(
            vault.requires_pending_verification(slot),
            pending,
            "{scenario}"
        );
        for other in base.credentials.iter().filter(|s| s.credential_id != id) {
            assert_eq!(vault.slot(&other.credential_id), Some(other));
        }
    }
}

#[test]
fn second_unconfirmed_rotation_remains_reserved_and_verify_resolves_its_chain() {
    let (_tmp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = confirmed_consumer_token("original-grant");
    register_fixture(&store, &original, "account");
    let mut vault = store.load().unwrap();
    let id = vault.credentials[0].credential_id.clone();
    let first = confirmed_consumer_token("first-rotation");
    assert!(!vault
        .record_isolated_token(&id, &original, first.clone())
        .unwrap());
    let mut second = confirmed_consumer_token("second-rotation");
    second.id_token = None;
    assert!(vault
        .record_isolated_token(&id, &first, second.clone())
        .unwrap());
    assert_eq!(vault.pending_refresh[&refresh_hash(&original)], first);
    assert_eq!(vault.pending_refresh[&refresh_hash(&first)], second);
    assert!(vault.requires_pending_verification(vault.slot(&id).unwrap()));
    store.save(&vault).unwrap();
    verify_with(
        &paths,
        &id,
        &Runner(|dir: &Path| {
            assert_eq!(
                read_isolated_token(dir)?.unwrap().token.refresh_token,
                "second-rotation"
            );
            write_refresh(dir, None)
        }),
        &UserInfo(verified),
    )
    .unwrap();
    let checked = store.load().unwrap();
    assert_eq!(
        checked.slot(&id).unwrap().token_payload.token.refresh_token,
        "second-rotation"
    );
    assert!(checked.pending_refresh.is_empty());
}

#[test]
fn unified_manual_code_subscription_receipt_is_exact_and_never_falls_back_to_gcp_or_json() {
    let (_tmp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let mut candidate = token("unified-manual-independent", Some(JWT));
    candidate.auth_method = Some(AuthMethod::Consumer);
    let receipt = new_credential_id();
    let billing = AgyLoginBilling::Subscription;
    let runner = UnifiedRunner(|dir: &Path| {
        assert!(!dir.join(UnixLayout::Legacy.cli()).exists());
        unix_layout::write_isolated(dir, UnixLayout::Unified, &candidate)
    });
    let _lock = store.lock_clear().unwrap();
    let result = login_with_checks(
        &store,
        "manual",
        false,
        &runner,
        AgyLoginSelection {
            manual_code: true,
            billing: Some(&billing),
            expected_identity: None,
            region_from: None,
            attempt: Some(&receipt),
            ambient_hash: &|| Ok(None),
        },
        |_, _| panic!("new manual login is not a reauthorization"),
    )
    .unwrap();
    assert!(result.login_identity.is_some());
    let stored = store.load().unwrap();
    assert_eq!(stored.credentials[0].token_payload, candidate);
    assert!(
        login_coordination::lookup_receipt(&stored, &receipt, Utc::now().timestamp())
            .receipt
            .is_some()
    );
    assert!(validate_manual_code(
        false,
        Some(&AgyLoginBilling::Gcp {
            project_id: "fixture-project".into(),
            location: Some("eu".into())
        }),
        true
    )
    .is_err());
    assert!(validate_manual_code(true, Some(&billing), true).is_err());
    assert!(validate_manual_code(false, None, true).is_ok());
    assert!(!paths.gemini_dir().exists());
}

#[cfg(unix)]
#[test]
fn unified_run_plan_binds_marker_and_writes_back_only_expected_layout() {
    let (_tmp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = confirmed_consumer_token("run-unified-original");
    register_fixture(&store, &original, "work");
    let plan = prepare_run_with_active(
        &paths,
        &store,
        RunTarget::Alias("work"),
        |_| Ok(None),
        UnixLayout::Unified,
    )
    .unwrap();
    assert!(plan.marker().unwrap().starts_with(b"linux-unified:"));
    let mut rotated = unix_layout::read_isolated(&plan.dir, Some(UnixLayout::Unified))
        .unwrap()
        .unwrap();
    rotated.token.refresh_token = "run-unified-rotated".into();
    unix_layout::write_isolated(&plan.dir, UnixLayout::Unified, &rotated).unwrap();
    finish_run(&store, &plan).unwrap();
    assert_eq!(
        store.load().unwrap().credentials[0]
            .token_payload
            .token
            .refresh_token,
        "run-unified-rotated"
    );
    assert!(!plan.dir.join(UnixLayout::Legacy.cli()).exists());
}

#[test]
fn exact_grant_verification_coordinates_distinct_data_roots_and_never_replays_unknown() {
    let (temp, paths_a) = fixture();
    let paths_b = Paths::from_dirs(
        temp.path().join("home"),
        temp.path().join("other-data"),
        None,
        None,
    );
    let a = AgyStore::new(&paths_a);
    let b = AgyStore::new(&paths_b);
    let original = confirmed_consumer_token("fixture-copied-grant");
    register_fixture(&a, &original, "one");
    register_fixture(&b, &original, "copy");
    let first = a.acquire_grant(&original).unwrap();
    let never = Runner(|_: &Path| panic!("duplicate grant reached provider"));
    assert!(verify_with(&paths_b, "copy", &never, &UserInfo(verified)).is_err());
    let mut other = confirmed_consumer_token("fixture-unrelated-grant");
    other.id_token = None;
    other.id_token_email = "unrelated@example.test".into();
    register_fixture(&b, &other, "other");
    let other_lease = b.acquire_grant(&other).unwrap();
    drop(other_lease);
    drop(first);

    let calls = Cell::new(0);
    let uncertain = Runner(|_: &Path| {
        calls.set(calls.get() + 1);
        Err(CoreError::CommandFailed(
            "fixture invocation lost its result".into(),
        ))
    });
    assert!(verify_with(&paths_a, "one", &uncertain, &UserInfo(verified)).is_err());
    assert_eq!(calls.get(), 1);
    assert!(verify_with(&paths_b, "copy", &never, &UserInfo(verified)).is_err());
    assert!(b.acquire_grant(&other).is_ok());
}

#[test]
fn dispatched_run_recovery_never_clears_old_grant_even_if_home_unchanged() {
    for rotate in [false, true] {
        let (temp, paths_a) = fixture();
        let paths_b = Paths::from_dirs(
            temp.path().join("home"),
            temp.path().join("other-data"),
            None,
            None,
        );
        let a = AgyStore::new(&paths_a);
        let b = AgyStore::new(&paths_b);
        let original = confirmed_consumer_token("copied-exact-run-grant");
        let rotated = confirmed_consumer_token("fresh-run-grant");
        register_fixture(&a, &original, "one");
        register_fixture(&b, &original, "copy");
        let mut plan = prepare_run(&paths_a, &a, RunTarget::Alias("one")).unwrap();
        let mut lease = plan.grant.take().unwrap();
        let marker = plan.dir.join(RUN_PENDING);
        let mut record = GrantRunMarker::new(&plan).unwrap();
        record.save(&marker).unwrap();
        lease.begin().unwrap();
        record.phase = RunPhase::DispatchPending;
        record.save(&marker).unwrap();
        if rotate {
            write_isolated_token(&plan.dir, &rotated).unwrap();
        }
        let home = plan.dir.clone();
        drop(lease);
        drop(plan);
        assert!(b.acquire_grant(&original).is_err());
        assert!(GrantUse::recover(
            &paths_b.data_dir,
            b.grant_profile().unwrap(),
            GrantProvider::Agy,
            Fingerprint::from_refresh(&original.token.refresh_token).unwrap()
        )
        .is_err());
        let presence =
            OperationLock::at(&home.join("antigravity-cli/presence"), "fixture.lock").unwrap();
        assert!(recover_run(&paths_a, "one").is_err());
        assert!(marker.exists());
        assert!(b.acquire_grant(&original).is_err());
        drop(presence);
        let recovered = recover_run(&paths_a, "one");
        assert_eq!(recovered.is_ok(), rotate);
        if !rotate {
            assert!(
                matches!(recovered, Err(CoreError::RecoveryRequired(message)) if message.contains("Recovered the original AGY isolated home"))
            );
        }
        assert!(!marker.exists());
        assert!(b.acquire_grant(&original).is_err());
        assert!(b.acquire_grant(&rotated).is_ok());
        let after = a.load().unwrap();
        let slot = after.resolve_switch_target("one").unwrap().1;
        assert_eq!(
            slot.refresh_hash,
            refresh_hash(if rotate { &rotated } else { &original })
        );
    }
}

#[test]
fn run_phase_recovery_handles_prepared_and_completed_fence_crash_boundaries() {
    for (phase, fenced) in [
        (RunPhase::Prepared, false),
        (RunPhase::Prepared, true),
        (RunPhase::AbortedBeforeNative, true),
        (RunPhase::AbortedBeforeNative, false),
        (RunPhase::Completed, true),
        (RunPhase::Completed, false),
    ] {
        let (_temp, paths) = fixture();
        let store = AgyStore::new(&paths);
        let original = confirmed_consumer_token("phase-original");
        register_fixture(&store, &original, "one");
        let mut plan = prepare_run(&paths, &store, RunTarget::Alias("one")).unwrap();
        let mut grant = plan.grant.take().unwrap();
        let path = plan.dir.join(RUN_PENDING);
        let mut record = GrantRunMarker::new(&plan).unwrap();
        record.save(&path).unwrap();
        if fenced || phase != RunPhase::Prepared {
            grant.begin().unwrap();
        }
        if phase == RunPhase::Completed {
            record.phase = RunPhase::DispatchPending;
            record.save(&path).unwrap();
            // A run home has its actual old access token, unlike the verification
            // fixture which deliberately blanks access before refreshing.
            let mut refreshed = read_isolated_token(&plan.dir).unwrap().unwrap();
            assert_eq!(refreshed.token.access_token, "old-access");
            refreshed.token.access_token = "new-access".into();
            write_isolated_token(&plan.dir, &refreshed).unwrap();
            let (pending, observed, token_digest, slot_digest) =
                finish_run_with_observation(&store, &plan).unwrap();
            assert!(!pending);
            assert_ne!(slot_digest, sha256(&encode_json(&plan.slot).unwrap()));
            record.phase = RunPhase::Completed;
            record.observed_token = Some(token_digest);
            record.persisted_slot = Some(slot_digest);
            record.save(&path).unwrap();
            if !fenced {
                grant.finish(Some(observed), true).unwrap();
            } else {
                drop(grant);
            }
        } else if phase == RunPhase::AbortedBeforeNative {
            record.phase = phase;
            record.save(&path).unwrap();
            if fenced {
                drop(grant);
            } else {
                grant.cancel_before_dispatch().unwrap();
            }
        } else {
            drop(grant);
        }
        drop(plan);
        assert_eq!(store.acquire_grant(&original).is_ok(), !fenced);
        recover_run(&paths, "one").unwrap();
        assert!(!path.exists());
        assert!(store.acquire_grant(&original).is_ok());
    }
}

#[test]
fn successful_refresh_without_actual_access_token_keeps_old_grant_fenced() {
    let (_temp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = confirmed_consumer_token("fixture-no-access");
    register_fixture(&store, &original, "one");
    let never_info = UserInfo(|_: &str| panic!("missing access token reached userinfo"));
    let result = verify_with(&paths, "one", &Runner(|_: &Path| Ok(())), &never_info);
    assert!(
        matches!(result, Err(CoreError::RecoveryRequired(message)) if message.contains("did not write a refreshed access token"))
    );
    assert!(store.acquire_grant(&original).is_err());
}

#[test]
fn known_missing_native_executable_does_not_leave_grant_or_home_fenced() {
    let (temp, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = confirmed_consumer_token("fixture-not-dispatched");
    register_fixture(&store, &original, "work");
    let program = temp
        .path()
        .join(format!("agy{}", std::env::consts::EXE_SUFFIX));
    let result = run(
        &paths,
        RunTarget::Alias("work"),
        false,
        &[program.into_os_string()],
    );
    assert!(matches!(result, Err(CoreError::Io(error)) if error.kind() == io::ErrorKind::NotFound));
    let plan = prepare_run(&paths, &store, RunTarget::Alias("work")).unwrap();
    assert!(!plan.dir.join(RUN_PENDING).exists());
    assert_eq!(plan.slot.token_payload, original);
}

#[test]
fn root_exit_zero_clears_grant_only_if_no_owned_helper_was_forcibly_stopped() {
    let modes = [
        "natural-zero",
        "orphan-zero",
        #[cfg(target_os = "linux")]
        "orphan-zero-close",
    ];
    for mode in modes {
        let (temp, paths) = fixture();
        let store = AgyStore::new(&paths);
        let binary = mock_program(temp.path(), "agy");
        let original = confirmed_consumer_token("fixture-tree-grant");
        register_fixture(&store, &original, "work");
        let result = run(
            &paths,
            RunTarget::Alias("work"),
            false,
            &[binary.into_os_string(), mode.into()],
        )
        .unwrap();
        assert_eq!(result.exit_code, 0);
        let slot = store
            .load()
            .unwrap()
            .resolve_switch_target("work")
            .unwrap()
            .1
            .clone();
        let marker = paths
            .agy_homes_dir()
            .join(managed_home_name(&slot.credential_id))
            .join(RUN_PENDING);
        let forced = mode != "natural-zero";
        if forced {
            assert!(temp.path().join("ready").is_file());
            assert!(matches!(
                result.token_persistence_error,
                Some(CoreError::RecoveryRequired(_))
            ));
            assert!(marker.exists());
            assert!(store.acquire_grant(&original).is_err());
            fs::write(temp.path().join("release"), "").unwrap();
            thread::sleep(Duration::from_millis(100));
            assert!(!temp.path().join("survived").exists());
            assert!(matches!(
                recover_run(&paths, "work"),
                Err(CoreError::RecoveryRequired(_))
            ));
            assert!(!marker.exists());
            assert!(store.acquire_grant(&original).is_err());
        } else {
            assert!(result.token_persistence_error.is_none());
            assert!(!marker.exists());
            assert!(store.acquire_grant(&original).is_ok());
        }
        assert_eq!(slot.token_payload, original);
    }
}

#[test]
fn failed_verify_spawn_releases_only_unchanged_staging() {
    for mode in ["unstarted", "unknown", "changed"] {
        let (_dir, paths) = fixture();
        let store = AgyStore::new(&paths);
        let original = token("fixture-verify-before-spawn", Some(JWT));
        register_fixture(&store, &original, "work");
        let id = store.load().unwrap().credentials[0].credential_id.clone();
        let runner = Runner(|dir: &Path| {
            if mode == "changed" {
                let mut token = read_isolated_token(dir)?.unwrap();
                token.token.access_token = "unexpected-change".into();
                write_isolated_token(dir, &token)?;
            }
            if mode == "unknown" {
                Err(CoreError::CommandFailed(
                    "synthetic wrapper result unknown".into(),
                ))
            } else {
                Err(CoreError::ProviderNotStarted(
                    "synthetic OS launch failure".into(),
                ))
            }
        });
        let no_userinfo = UserInfo(|_: &str| -> Result<AgyIdentity, CoreError> {
            panic!("a failed invocation must not query identity")
        });
        let _lock = store.lock_clear().unwrap();
        let mut vault = store.load().unwrap();
        let error = store
            .verify_slot(&mut vault, &id, &runner, &no_userinfo)
            .err()
            .expect("failed refresh");
        let preserved = fs::read_dir(paths.data_dir.join("verify"))
            .unwrap()
            .next()
            .is_some();
        assert_eq!(preserved, mode != "unstarted");
        assert_eq!(store.acquire_grant(&original).is_ok(), mode == "unstarted");
        if mode == "unstarted" {
            assert!(matches!(error, CoreError::ProviderNotStarted(_)));
            let succeeding = Runner(|dir: &Path| {
                let mut token = read_isolated_token(dir)?.unwrap();
                token.token.access_token = "new-access".into();
                write_isolated_token(dir, &token)
            });
            assert!(store
                .verify_slot(&mut vault, &id, &succeeding, &UserInfo(verified))
                .is_ok());
        } else {
            assert!(matches!(error, CoreError::RecoveryRequired(_)));
        }
    }
}

#[test]
fn failed_retry_spawn_does_not_remove_evidence_of_first_rotation() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = token("fixture-first-attempt", Some(JWT));
    register_fixture(&store, &original, "work");
    let id = store.load().unwrap().credentials[0].credential_id.clone();
    let attempts = Cell::new(0);
    let runner = Runner(|dir: &Path| {
        if attempts.replace(attempts.get() + 1) == 0 {
            let mut changed = read_isolated_token(dir)?.unwrap();
            changed.token.refresh_token = "fixture-first-rotation".into();
            write_isolated_token(dir, &changed)?;
            return Err(CoreError::CredentialInvalid(
                "synthetic invalid grant after rotation".into(),
            ));
        }
        Err(CoreError::ProviderNotStarted(
            "synthetic retry spawn failed".into(),
        ))
    });
    let _lock = store.lock_clear().unwrap();
    let mut vault = store.load().unwrap();
    let error = store
        .verify_slot(&mut vault, &id, &runner, &UserInfo(verified))
        .err()
        .unwrap();
    assert_eq!(attempts.get(), 2);
    assert!(matches!(error, CoreError::RecoveryRequired(_)));
    let saved = store.load().unwrap();
    let pending = &saved.pending_refresh[&refresh_hash(&original)];
    assert_eq!(pending.token.refresh_token, "fixture-first-rotation");
    assert!(store.acquire_grant(&original).is_err());
    assert!(store.acquire_grant(pending).is_ok());
    assert!(fs::read_dir(paths.data_dir.join("verify"))
        .unwrap()
        .next()
        .is_some());
}

fn establish_verified_alternate_fixture(paths: &Paths, id: &str) -> AgyOAuthTokenFile {
    // Run the existing verification protocol on its known layout first.
    // No provider network; the fake userinfo confirms the synthetic subject.
    let runner = UnifiedRunner(|dir: &Path| {
        let mut actual = unix_layout::read_isolated(dir, Some(UnixLayout::Unified))?.unwrap();
        actual.token.access_token = "new-access".into();
        unix_layout::write_isolated(dir, UnixLayout::Unified, &actual)
    });
    assert!(
        verify_with(paths, id, &runner, &UserInfo(verified))
            .unwrap()
            .verified
            == Some(true)
    );
    let vault = AgyStore::new(paths).load().unwrap();
    let slot = vault.slot(id).unwrap();
    assert_eq!(slot.health, CredentialHealth::Valid);
    assert!(slot.last_verified_at > 0);
    slot.token_payload.clone()
}

#[test]
fn private_verify_accepts_only_confirmed_single_alternate_cli_layout() {
    for mode in [
        "success",
        "unknown",
        "wrong-route",
        "wrong-owner",
        "mixed",
        "desktop",
    ] {
        let (_tmp, paths) = fixture();
        let store = AgyStore::new(&paths);
        let original = confirmed_consumer_token("original-private-layout");
        register_fixture(&store, &original, "consumer");
        let id = store.load().unwrap().credentials[0].credential_id.clone();
        let original = establish_verified_alternate_fixture(&paths, &id);
        let runner = UnifiedRunner(|dir: &Path| {
            let mut actual = unix_layout::read_isolated(dir, Some(UnixLayout::Unified))?.unwrap();
            actual.token.access_token = "new-access".into();
            actual.token.refresh_token = "rotated-private-layout".into();
            if mode == "wrong-route" {
                actual.auth_method = Some(AuthMethod::Gcp);
            }
            if mode == "wrong-owner" {
                actual.id_token_email = "wrong@example.test".into();
            }
            if mode != "mixed" {
                fs::remove_file(dir.join(UnixLayout::Unified.cli()))?;
            }
            let path = if mode == "desktop" {
                UnixLayout::Legacy.desktop()
            } else {
                UnixLayout::Legacy.cli()
            };
            atomic_write(&dir.join(path), &encode_json(&actual)?)?;
            if mode == "unknown" {
                return Err(CoreError::RecoveryRequired(
                    "synthetic unknown provider terminal".into(),
                ));
            }
            Ok(())
        });
        let called = Cell::new(false);
        let result = verify_with(
            &paths,
            &id,
            &runner,
            &UserInfo(|access: &str| {
                called.set(true);
                verified(access)
            }),
        );
        let after = store.load().unwrap();
        if mode == "success" {
            assert!(result.is_ok(), "{:?}", result.err());
            assert!(called.get());
            assert_eq!(
                after.slot(&id).unwrap().token_payload.token.refresh_token,
                "rotated-private-layout"
            );
        } else {
            assert!(result.is_err());
            assert!(!called.get());
            assert_eq!(after.slot(&id).unwrap().token_payload, original);
            assert!(fs::read_dir(paths.data_dir.join("verify"))
                .unwrap()
                .next()
                .is_some());
        }
        assert!(store.acquire_grant(&original).is_err());
        assert!(!paths.gemini_dir().exists());
    }
}

#[cfg(target_os = "linux")]
fn hub_roster_fixture(paths: &Paths, original: &AgyOAuthTokenFile) -> PathBuf {
    use std::os::unix::fs::symlink;
    let root = paths.gemini_dir();
    let home = root.parent().unwrap().to_owned();
    create_private_dir(&home).unwrap();
    create_private_dir(&root.join("antigravity-cli")).unwrap();
    atomic_write(
        &root.join(UnixLayout::Unified.cli()),
        &encode_json(original).unwrap(),
    )
    .unwrap();
    atomic_write(
        &root.join("antigravity-cli/antigravity-oauth-token-unified-session"),
        b"",
    )
    .unwrap();
    symlink(
        "antigravity-cli/antigravity-oauth-token-unified",
        root.join(UnixLayout::Unified.desktop()),
    )
    .unwrap();
    symlink(
        "antigravity-cli/antigravity-oauth-token-unified-session",
        root.join("jetski-standalone-oauth-token-unified-session"),
    )
    .unwrap();
    home
}

#[cfg(target_os = "linux")]
#[test]
fn hub_status_reports_exact_shared_alias_without_enabling_mutation() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = confirmed_consumer_token("hub-status-grant");
    register_fixture(&store, &original, "saved-hub");
    let home = hub_roster_fixture(&paths, &original);
    let read = |p: &Paths| {
        display_login_with_hub(p, |root| {
            super::super::linux::hub_alias::observe_fixture(root, &home)
        })
    };
    assert_eq!(
        active_alias_with(&paths, read).unwrap().as_deref(),
        Some("saved-hub")
    );
    assert!(
        read_active_token(&paths).is_err(),
        "native mutation readers must not follow the Hub alias"
    );
    let before = store.load().unwrap();
    assert!(save(&paths, "must-not-save").is_err());
    assert_eq!(store.load().unwrap().credentials, before.credentials);
    let root = paths.gemini_dir();
    assert_eq!(
        fs::read(root.join(UnixLayout::Unified.cli())).unwrap(),
        encode_json(&original).unwrap()
    );
    assert!(
        fs::symlink_metadata(root.join(UnixLayout::Unified.desktop()))
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn hub_normal_roster_and_disk_overview_have_no_actionable_saved_identity() {
    let (_dir, paths) = fixture();
    let store = AgyStore::new(&paths);
    let original = confirmed_consumer_token("hub-roster-grant");
    register_fixture(&store, &original, "saved-hub");
    let mut other = confirmed_consumer_token("hub-other-grant");
    other.id_token = None;
    other.id_token_email = "hub-other@example.test".into();
    register_fixture(&store, &other, "other");
    let home = hub_roster_fixture(&paths, &original);
    let read = |p: &Paths| {
        display_login_with_hub(p, |root| {
            super::super::linux::hub_alias::observe_fixture(root, &home)
        })
    };
    let list = list_display_with(&paths, true, read).unwrap();
    let disk = list_display_with(&paths, false, read).unwrap();
    assert_eq!(encode_json(&list).unwrap(), encode_json(&disk).unwrap());
    assert_eq!(list.iter().filter(|row| row.active).count(), 1);
    assert!(list
        .iter()
        .any(|row| row.active && row.alias == "saved-hub"));
    assert!(list.iter().all(|row| row.login_save_state.is_none()
        && row.login_save_binding.is_none()
        && row.reauth_identity.is_none()
        && row.quota_identity.is_none()));
    let before = store.load().unwrap();
    assert_eq!(before.credentials.len(), 2);
    // Broken/wrong alias pair never falls back to the displayed account.
    let alias = paths.gemini_dir().join(UnixLayout::Unified.desktop());
    fs::remove_file(&alias).unwrap();
    std::os::unix::fs::symlink("antigravity-cli/antigravity-oauth-token", &alias).unwrap();
    assert!(list_display_with(&paths, true, read).is_err());
    assert!(list_display_with(&paths, false, read).is_err());
    assert_eq!(store.load().unwrap().credentials, before.credentials);
}

#[test]
fn alternate_private_verify_requires_previously_verified_subject_and_matching_userinfo() {
    for mode in [
        "no-old-subject",
        "imported-unverified-subject",
        "same-email-other-subject",
        "known-subject-success",
    ] {
        let (_dir, paths) = fixture();
        let store = AgyStore::new(&paths);
        let original = if mode == "no-old-subject" {
            let mut token = token("alternate-email-only", None);
            token.auth_method = Some(AuthMethod::Consumer);
            token
        } else {
            confirmed_consumer_token("alternate-known-subject")
        };
        if mode == "imported-unverified-subject" {
            let source = _dir.path().join("import.json");
            fs::write(&source, encode_json(&original).unwrap()).unwrap();
            import(&paths, &source, Some("consumer")).unwrap();
        } else {
            register_fixture(&store, &original, "consumer");
        }
        let before = store.load().unwrap();
        let id = before.credentials[0].credential_id.clone();
        let original = if matches!(mode, "no-old-subject" | "imported-unverified-subject") {
            assert_eq!(
                before.slot(&id).unwrap().health,
                CredentialHealth::Unverified
            );
            assert_eq!(before.slot(&id).unwrap().last_verified_at, 0);
            original
        } else {
            establish_verified_alternate_fixture(&paths, &id)
        };
        let runner = UnifiedRunner(|dir: &Path| {
            let mut actual = unix_layout::read_isolated(dir, Some(UnixLayout::Unified))?.unwrap();
            actual.token.access_token = "new-access".into();
            actual.token.refresh_token = "alternate-rotated-subject".into();
            // No JWT means the userinfo result is the explicit observed subject.
            actual.id_token = None;
            fs::remove_file(dir.join(UnixLayout::Unified.cli()))?;
            atomic_write(&dir.join(UnixLayout::Legacy.cli()), &encode_json(&actual)?)
        });
        let userinfo_called = Cell::new(false);
        let outcome = verify_with(
            &paths,
            &id,
            &runner,
            &UserInfo(|_: &str| {
                userinfo_called.set(true);
                Ok(AgyIdentity {
                    email: EMAIL.into(),
                    sub: if matches!(
                        mode,
                        "known-subject-success" | "imported-unverified-subject"
                    ) {
                        SUBJECT.into()
                    } else {
                        "different-subject".into()
                    },
                })
            }),
        );
        let after = store.load().unwrap();
        if mode == "known-subject-success" {
            assert!(outcome.is_ok());
            assert_eq!(
                after.slot(&id).unwrap().token_payload.token.refresh_token,
                "alternate-rotated-subject"
            );
        } else {
            let error = outcome.expect_err("unconfirmed alternate must fail");
            assert!(matches!(error, CoreError::RecoveryRequired(_)));
            if mode == "imported-unverified-subject" {
                assert!(error
                    .to_string()
                    .contains("previously verified authorization"));
            }
            assert_eq!(after.slot(&id).unwrap().token_payload, original);
            assert!(fs::read_dir(paths.data_dir.join("verify"))
                .unwrap()
                .next()
                .is_some());
        }
        assert_eq!(
            userinfo_called.get(),
            matches!(mode, "same-email-other-subject" | "known-subject-success")
        );
        assert!(store.acquire_grant(&original).is_err());
    }
}

#[test]
fn explicit_billing_layout_gate_maps_only_known_storage_conflict() {
    struct LayoutProbe<F>(F);
    impl<F: Fn(&Path) -> Result<(), CoreError>> AgyCliRunner for LayoutProbe<F> {
        fn unix_layout(&self, _: &Paths) -> Result<UnixLayout, CoreError> {
            Ok(UnixLayout::Unified)
        }
        #[cfg(windows)]
        fn simulate_unix_layout(&self) -> bool {
            true
        }
        fn refresh(&self, _: &Path) -> Result<(), CoreError> {
            panic!("login fixture must not refresh")
        }
        fn login(&self, dir: &Path, _: bool) -> Result<(), CoreError> {
            (self.0)(dir)
        }
    }
    for (conflict, selected_billing) in [(true, true), (false, true), (true, false)] {
        let (_dir, paths) = fixture();
        let store = AgyStore::new(&paths);
        let billing = AgyLoginBilling::Gcp {
            project_id: PROJECT.into(),
            location: Some("global".into()),
        };
        let first = gcp_token("layout-first");
        let second = gcp_token("layout-second");
        let runner = LayoutProbe(|dir: &Path| {
            let cli = dir.join(UnixLayout::Unified.cli());
            if conflict {
                unix_layout::write_isolated(dir, UnixLayout::Unified, &first)?;
                atomic_write(
                    &dir.join(UnixLayout::Unified.desktop()),
                    &encode_json(&second)?,
                )
            } else {
                // A malformed source is not a billing diagnosis.
                fs::create_dir_all(cli)?;
                Ok(())
            }
        });
        let _lock = store.lock_clear().unwrap();
        let error = login_with_guard_bound(
            &store,
            "cloud",
            false,
            &runner,
            selected_billing.then_some(&billing),
            None,
            |_, _| Ok(None),
        )
        .expect_err("unconfirmed native sources");
        match (conflict, selected_billing) {
            (true, true) => assert!(
                matches!(error, CoreError::PreflightBlocked { details: Some(d), .. } if d["reason"] == "agy_login_billing_mismatch")
            ),
            (true, false) => assert!(
                matches!(error, CoreError::PreflightBlocked { message, .. } if message == super::super::windows::STORAGE_CONFLICT_MESSAGE)
            ),
            (false, true) => {
                assert!(matches!(error, CoreError::PreflightBlocked { .. }));
                assert!(error.to_string().contains("Expected a regular file"));
            }
            _ => unreachable!(),
        }
        assert!(store.load().unwrap().credentials.is_empty());
    }
}
