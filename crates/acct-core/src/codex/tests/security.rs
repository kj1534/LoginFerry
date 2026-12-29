use super::*;
use crate::{
    paths::Paths,
    redact::redact_text,
    vault::{self, atomic_write, read_bytes, OperationLock},
};

#[test]
fn core_errors_have_protocol_codes_and_redacted_messages_and_details() {
    let cases = [
        (CoreError::blocked("busy"), 3, "PREFLIGHT_BLOCKED"),
        (
            CoreError::RecoveryRequired("pending".into()),
            3,
            "RECOVERY_REQUIRED",
        ),
        (
            CoreError::CredentialInvalid("invalid".into()),
            4,
            "CREDENTIAL_INVALID",
        ),
        (CoreError::InvalidArgs("bad args".into()), 2, "INVALID_ARGS"),
        (
            CoreError::InvalidConfig("bad config".into()),
            2,
            "INVALID_CONFIG",
        ),
        (
            CoreError::NotImplemented("pending".into()),
            1,
            "NOT_IMPLEMENTED",
        ),
        (
            CoreError::Io(std::io::Error::other("failure")),
            1,
            "IO_ERROR",
        ),
        (
            CoreError::CommandFailed("failure".into()),
            1,
            "COMMAND_FAILED",
        ),
        (CoreError::Internal("failure".into()), 1, "INTERNAL_ERROR"),
    ];
    for (error, code, name) in cases {
        assert_eq!(error.exit_code() as u8, code);
        assert_eq!(error.error_info().code, name);
    }
    let info = CoreError::PreflightBlocked {
        message: "Header Authorization: Basic abc".into(),
        details: Some(
            json!({"nested":[{"token":"arbitrary","reason":"eyJheader.body.sig"}],"pids":[123]}),
        ),
    }
    .error_info();
    assert_eq!(info.message, "Header Authorization: Basic [hidden]");
    assert_eq!(
        info.details.unwrap(),
        json!({"nested":[{"token":"[hidden]","reason":"[hidden]"}],"pids":[123]})
    );
}

#[test]
fn redact_credentials_from_headers_json_kv_and_recognizable_tokens() {
    for (input, expected) in [
        (
            "Authorization: Basic dGVzdDpzZWNyZXQ=",
            "Authorization: Basic [hidden]",
        ),
        (
            "Authorization: Bearer opaque.token=",
            "Authorization: Bearer [hidden]",
        ),
        (
            "Set-Cookie: SID=s1; HttpOnly\r\nCookie: SID=s2\r\nAccept: json",
            "Set-Cookie: [hidden]\r\nCookie: [hidden]\r\nAccept: json",
        ),
        (
            r#"{"Cookie":"x=\"y\"","Authorization":"Bearer token with spaces","other":"ok"}"#,
            r#"{"Cookie":"[hidden]","Authorization":"Bearer [hidden]","other":"ok"}"#,
        ),
        (
            r#"{"id_token":"quoted\"secret","api_key": "example","password":'another'}"#,
            r#"{"id_token":"[hidden]","api_key": "[hidden]","password":'[hidden]'}"#,
        ),
        (
            r#"{\"id_token\":\"opaque\",\"other\":1}"#,
            r#"{\"id_token\":\"[hidden]\",\"other\":1}"#,
        ),
        (
            "refreshToken%3Dhello&set=1 access_token=something",
            "refreshToken%3D[hidden]&set=1 access_token=[hidden]",
        ),
        (
            "ya29.foo 1//refresh eyJheader.body.signature sk-api",
            "[hidden] [hidden] [hidden] [hidden]",
        ),
        (
            "localized 已清理 eyJ.one & unrelated_key=value",
            "localized 已清理 eyJ.one & unrelated_key=value",
        ),
    ] {
        let redacted = redact_text(input, &[]);
        assert_eq!(redacted, expected, "{input}");
        assert_eq!(redact_text(&redacted, &[]), redacted);
    }
    for field in [
        "refresh_token",
        "access_token",
        "id_token",
        "api_key",
        "OPENAI_API_KEY",
        "CODEX_API_KEY",
        "CODEX_ACCESS_TOKEN",
        "token",
        "secret",
        "password",
        "key",
        "accessToken",
        "idToken",
        "client_secret",
    ] {
        let input = format!("{field}=arbitrary");
        assert_eq!(redact_text(&input, &[]), format!("{field}=[hidden]"));
    }
    let known = ["", "hid", "the secret value", "punct! %"];
    let value = redact_text("the secret value punct! % [hidden]", &known);
    assert_eq!(value, "[hidden] [hidden] [hidden]");
    assert_eq!(redact_text(&value, &known), value);
}

#[test]
fn parse_auth_matches_identity_hash_claim_and_rfc3339_contract() {
    use super::super::identity::{owner_sha256, refreshed_at};
    let raw = auth("alpha", 1);
    let mut doc: Value = serde_json::from_slice(&raw).unwrap();
    let identity = parse_auth(&raw).unwrap();
    assert_eq!(identity.email, "alpha@example.test");
    assert_eq!(identity.plan, "plus");
    assert_eq!(identity.owner(), owner_sha256("user-alpha", "alpha"));
    assert_eq!(
        owner_sha256("用户", "账号"),
        "e4e7414e0b6882472a8f76a5facd81c7ba5d77a76452d7a122c335a354c35e5a"
    );
    doc["auth_mode"] = json!("chatgptAuthTokens");
    doc["tokens"].as_object_mut().unwrap().remove("account_id");
    assert_eq!(parse_auth(&encode_json(&doc).unwrap()).unwrap(), identity);
    doc.as_object_mut().unwrap().remove("auth_mode");
    assert_eq!(parse_auth(&encode_json(&doc).unwrap()).unwrap(), identity);
    doc["tokens"]["account_id"] = json!("another-account");
    assert_eq!(
        parse_auth(&encode_json(&doc).unwrap()).unwrap().account_id,
        "another-account"
    );
    doc["last_refresh"] = json!("2026-11-01T08:00:00+08:00");
    assert_eq!(
        refreshed_at(&encode_json(&doc).unwrap()),
        refreshed_at(&raw)
    );
    doc["auth_mode"] = json!("apikey");
    assert_eq!(
        parse_auth(&encode_json(&doc).unwrap()).unwrap_err().code(),
        "CREDENTIAL_INVALID"
    );
    doc["auth_mode"] = json!("chatgpt");
    doc["tokens"]["id_token"] = json!("invalid");
    assert!(parse_auth(&encode_json(&doc).unwrap()).is_err());
}

#[test]
fn bounded_read_and_shared_config_write_guard() {
    let tmp = tempdir();
    for name in ["config.toml", "CONFIG.TOML", "Config.Toml"] {
        let path = tmp.path().join(name);
        fs::write(&path, CONFIG).unwrap();
        assert!(atomic_write(&path, b"replaced").is_err());
        assert!(vault::atomic_write_external(&path, b"replaced").is_err());
        assert_eq!(fs::read(&path).unwrap(), CONFIG);
    }
    #[cfg(windows)]
    for name in ["config.toml.", "config.toml ", "config.toml:stream"] {
        assert!(atomic_write(&tmp.path().join(name), b"replaced").is_err());
    }
    let large = tmp.path().join("large.json");
    File::create(&large)
        .unwrap()
        .set_len((vault::MAX_SIZE + 1) as u64)
        .unwrap();
    assert!(read_bytes(&large, true).is_err());
    let missing = tmp.path().join("missing");
    assert_eq!(read_bytes(&missing, true).unwrap(), None);
    assert!(read_bytes(&missing, false).is_err());
}

#[test]
fn lock_fails_immediately_in_same_thread_and_competing_worker_and_releases() {
    let f = Fixture::new(StateBackend::Json);
    let lock = OperationLock::acquire(&f.service.data).unwrap();
    let path = &f.service.data;
    let blocked = || {
        assert_eq!(
            OperationLock::acquire(path).err().unwrap().code(),
            "PREFLIGHT_BLOCKED"
        )
    };
    blocked();
    std::thread::scope(|s| s.spawn(blocked).join().unwrap());
    assert_eq!(
        f.service.save_current_desktop(None).unwrap_err().code(),
        "PREFLIGHT_BLOCKED"
    );
    drop(lock);
    assert!(OperationLock::acquire(path).is_ok());
}

#[test]
fn real_shared_codex_home_blocks_foreign_data_dirs_while_unrelated_home_is_available() {
    use crate::native_lock::NativeResource;
    let f = Fixture::new(StateBackend::Json);
    let foreign = Service::with_options(
        &f.service.home,
        &f.tmp.path().join("foreign-data"),
        StateBackend::Json,
        Arc::new(NoopTestCrypto),
        || Ok(()),
    )
    .unwrap();
    let before = f.targets();
    let native = f.service.native_acquire(false).unwrap();
    assert_eq!(
        foreign
            .save_current_desktop(Some("Foreign"))
            .unwrap_err()
            .code(),
        "PREFLIGHT_BLOCKED"
    );
    assert_eq!(
        foreign
            .switch("Beta", SwitchOptions::default())
            .err()
            .unwrap()
            .code(),
        "PREFLIGHT_BLOCKED"
    );
    assert_eq!(foreign.recover().unwrap_err().code(), "PREFLIGHT_BLOCKED");
    let unrelated = f.tmp.path().join("different-native-home");
    fs::create_dir(&unrelated).unwrap();
    fs::write(unrelated.join("auth.json"), auth("unrelated", 1)).unwrap();
    let other = Service::with_options(
        &unrelated,
        &f.tmp.path().join("unrelated-data"),
        StateBackend::Json,
        Arc::new(NoopTestCrypto),
        || Ok(()),
    )
    .unwrap();
    assert!(other.save_current_desktop(Some("Unrelated")).is_ok());
    assert!(f.targets() == before);
    // Simulate a process dying after recording ownership, before creating the
    // Codex transaction journal. Another data-dir cannot clear or claim it.
    let resource = NativeResource::directory(&f.service.home).unwrap();
    native.mark_pending_for(&resource).unwrap();
    drop(native);
    assert_eq!(foreign.recover().unwrap_err().code(), "RECOVERY_REQUIRED");
    assert_eq!(
        foreign
            .save_current_desktop(Some("Foreign"))
            .unwrap_err()
            .code(),
        "RECOVERY_REQUIRED"
    );
    assert!(f.service.inspect().unwrap().pending);
    assert!(!f.service.recover().unwrap().recovered);
    assert!(foreign.save_current_desktop(Some("Foreign")).is_ok());
    assert!(f.targets() == before);
}

#[test]
fn codex_shared_dry_run_does_not_create_resource_lock_or_native_fence() {
    let f = Fixture::new(StateBackend::Json);
    let root = crate::native_lock::root_for(f.tmp.path()).unwrap();
    assert!(!root.exists());
    let before = f.targets();
    let result = f
        .service
        .switch(
            "Beta",
            SwitchOptions {
                dry_run: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(result.data.dry_run);
    assert!(!root.exists());
    assert!(f.targets() == before);
}

#[test]
fn shared_codex_explicit_home_must_not_overlap_the_registered_root() {
    let tmp = tempdir();
    let home = tmp.path().join("profile");
    fs::create_dir(&home).unwrap();
    let root = home.join(".codex-accounts");
    let data = tmp.path().join("data");
    for overlapping in [&root, &root.join("slot"), &home] {
        let paths = Paths::from_dirs(home.clone(), data.clone(), Some(overlapping.clone()), None);
        assert!(Service::from_paths(&paths).is_err());
    }
}

#[test]
fn codex_gui_lifecycle_rejects_custom_home_and_binds_default_native_fence() {
    use crate::{codex::service::lifecycle_service, native_lock::NativeResource};
    let tmp = tempdir();
    let profile = tmp.path().join("profile");
    let home = profile.join(".codex");
    let other = profile.join("independent-cli-home");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir(&other).unwrap();
    let owner = Service::with_options(
        &home,
        &tmp.path().join("owner-data"),
        StateBackend::Json,
        Arc::new(NoopTestCrypto),
        || Ok(()),
    )
    .unwrap();
    let resource = NativeResource::directory(&home).unwrap();
    let native = owner.native_acquire(false).unwrap();
    native.mark_pending_for(&resource).unwrap();
    drop(native);
    let data = tmp.path().join("foreign-data");
    let custom = Paths::from_dirs(profile.clone(), data.clone(), Some(other.clone()), None);
    assert!(matches!(
        lifecycle_service(&custom, &profile, None, &[]),
        Err(CoreError::PreflightBlocked { .. })
    ));
    let default = Paths::from_dirs(profile.clone(), data.clone(), None, None);
    for rejected in [
        other.as_path(),
        Path::new("relative-codex-home"),
        Path::new(""),
    ] {
        assert!(matches!(
            lifecycle_service(&default, &profile, Some(rejected), &[]),
            Err(CoreError::PreflightBlocked { .. })
        ));
    }
    // A caller can point --codex-home at the real default and still pass a
    // separate HOME/USERPROFILE to the direct executable. That must fail before
    // any GUI action or lock on the wrong home. The two overrides are checked
    // independently, not only when CODEX_HOME is absent.
    for inherited in [
        &[other.as_path()][..],
        &[profile.as_path(), other.as_path()][..],
        &[Path::new("relative-profile")][..],
        &[Path::new("")][..],
    ] {
        assert!(matches!(
            lifecycle_service(&default, &profile, Some(&home), inherited),
            Err(CoreError::PreflightBlocked { .. })
        ));
    }
    let gui = lifecycle_service(&default, &profile, Some(&home), &[profile.as_path()]).unwrap();
    assert_eq!(gui.home, owner.home);
    // Validation itself doesn't create data or invoke GUI process APIs.
    assert!(!data.exists());
    // Exercise the same native guard used before Start/Stop, not the GUI APIs.
    assert_eq!(
        gui.lifecycle_native().err().unwrap().code(),
        "RECOVERY_REQUIRED"
    );
    assert!(!data.join("pending.json").exists());
    assert!(!data.join("pending.dpapi").exists());
    // Independently selected CLI homes still have their own native-resource key.
    let independent = Service::with_options(
        &other,
        &data,
        StateBackend::Json,
        Arc::new(NoopTestCrypto),
        || Ok(()),
    )
    .unwrap();
    assert!(independent.native_acquire(false).is_ok());
    assert!(!owner.recover().unwrap().recovered);
}

#[test]
fn paths_use_the_explicit_directory_overrides() {
    let tmp = tempdir();
    let home = tmp.path().join("synthetic-home");
    let data = tmp.path().join("data");
    let desktop = tmp.path().join("desktop");
    let config = tmp.path().join("custom.toml");
    let paths = Paths::from_dirs(
        home.clone(),
        data.clone(),
        Some(desktop.clone()),
        Some(config.clone()),
    );
    assert_eq!(paths.data_dir, data);
    assert_eq!(paths.codex_desktop_home, desktop);
    assert_eq!(paths.codex_accounts_root, home.join(".codex-accounts"));
    assert_eq!(paths.pi_agent_dir, home.join(".pi/agent"));
    assert_eq!(paths.config, Some(config));
}

#[cfg(windows)]
#[test]
fn dpapi_round_trip_and_bad_ciphertext() {
    use vault::{DpapiCrypto, VaultCrypto};
    let plaintext = b"synthetic credential only";
    let encrypted = DpapiCrypto.encrypt(plaintext).unwrap();
    assert!(!encrypted
        .windows(plaintext.len())
        .any(|part| part == plaintext));
    assert_eq!(DpapiCrypto.decrypt(&encrypted).unwrap(), plaintext);
    assert!(DpapiCrypto.decrypt(b"unreadable ciphertext").is_err());
}

#[cfg(windows)]
fn access_denied_inventory_failure(error: &CoreError) -> bool {
    let CoreError::PreflightBlocked {
        message,
        details: None,
    } = error
    else {
        return false;
    };
    let Some((pid, reason)) = message
        .strip_prefix("Could not inspect Codex process PID ")
        .and_then(|message| message.split_once(": "))
    else {
        return false;
    };
    // Compare the native error's full localized representation, not a generic
    // permission string or an arbitrary preflight failure.
    let denied = std::io::Error::from_raw_os_error(
        windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED as i32,
    )
    .to_string();
    pid.parse::<u32>().is_ok_and(|pid| pid != 0) && reason == denied
}

#[test]
fn process_inventory_runs_read_only() {
    match super::super::platform::codex_processes() {
        Ok(pids) => assert!(pids.windows(2).all(|pids| pids[0] < pids[1])),
        Err(error) => {
            // A non-admin runner may share a host with a same-name process
            // owned by another principal. Failing closed is the correct
            // result when the image/owner cannot be queried, not an empty list.
            #[cfg(windows)]
            assert!(access_denied_inventory_failure(&error), "{error}");
            #[cfg(not(windows))]
            panic!("{error}");
        }
    }
}

#[cfg(windows)]
#[test]
fn inventory_smoke_only_accepts_exact_access_denied_refusal() {
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER};
    let denied = std::io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32);
    let invalid = std::io::Error::from_raw_os_error(ERROR_INVALID_PARAMETER as i32);
    assert!(access_denied_inventory_failure(&CoreError::blocked(
        format!("Could not inspect Codex process PID 123: {denied}")
    )));
    for error in [
        CoreError::blocked(format!(
            "Could not inspect Codex process PID 123: {invalid}"
        )),
        CoreError::blocked(format!("Could not inspect Codex process PID 0: {denied}")),
        CoreError::blocked(format!(
            "Could not inspect Codex process PID 123: {denied} (unexpected)"
        )),
        CoreError::blocked(format!("Unrelated preflight: {denied}")),
        CoreError::CommandFailed(format!("Could not inspect Codex process PID 123: {denied}")),
    ] {
        assert!(!access_denied_inventory_failure(&error));
    }
}

#[cfg(unix)]
#[test]
fn private_permissions_and_symlinks_are_enforced() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let tmp = tempdir();
    let dir = tmp.path().join("protected");
    let path = dir.join("vault.json");
    atomic_write(&path, b"vault").unwrap();
    assert_eq!(
        fs::metadata(dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let ancestor = tmp.path().join("ancestor");
    let existing = ancestor.join("existing");
    fs::create_dir_all(&existing).unwrap();
    for dir in [&ancestor, &existing] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let lock_path = existing.join("operation.lock");
    fs::write(&lock_path, []).unwrap();
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o644)).unwrap();
    let _lock = OperationLock::acquire(&existing).unwrap();
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&existing), 0o700);
    assert_eq!(mode(&lock_path), 0o600);
    assert_eq!(mode(&ancestor), 0o755);
    let link = tmp.path().join("link");
    symlink(path, &link).unwrap();
    assert!(read_bytes(&link, true).is_err());
    assert!(atomic_write(&link, b"new").is_err());
    let linked_parent = tmp.path().join("linked-parent");
    symlink(tmp.path(), &linked_parent).unwrap();
    assert!(atomic_write(&linked_parent.join("nested").join("vault.json"), b"new").is_err());
    assert!(!tmp.path().join("nested").exists());
}

#[cfg(windows)]
#[test]
fn mounted_roots_share_locks_and_switch_without_trusting_managed_children() {
    use crate::codex::headless::Headless;

    let mut f = Fixture::new(StateBackend::Sqlite);
    let tmp = tempfile::tempdir().unwrap();
    let profile = tmp.path().join("profile");
    let data = tmp.path().join("data");
    vault::junction(&profile, f.tmp.path());
    vault::junction(&data, &f.service.data);
    let paths = Paths::from_dirs(
        profile.clone(),
        data.clone(),
        Some(profile.join("codex")),
        Some(data.join("notes.toml")),
    );
    fs::write(data.join("notes.toml"), "annotations = []").unwrap();
    assert!(crate::magpie::overlay::read(&paths).unwrap().is_empty());
    let lock = OperationLock::acquire(&data).unwrap();
    assert!(OperationLock::acquire_existing_shared(&f.service.data).is_err());
    drop(lock);
    let store = vault::VaultStore::new(&data, &NoopTestCrypto);
    let accounts = store.load().unwrap();
    assert_eq!(accounts.accounts.len(), 2);
    store.save(&accounts).unwrap();
    f.service = Service::with_options(
        &profile.join("codex"),
        &data,
        StateBackend::Sqlite,
        Arc::new(NoopTestCrypto),
        || Ok(()),
    )
    .unwrap();
    assert_eq!(f.switch("Beta"), (1, 1));
    assert_eq!(fs::read(profile.join("codex/config.toml")).unwrap(), CONFIG);
    assert!(!f.service.journal().pending().unwrap());

    let outside = tmp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    let headless = Headless::from_paths(&paths).unwrap();
    headless.init_headless_dir("ok").unwrap();
    vault::junction(&profile.join(".codex-accounts").join("linked"), &outside);
    assert!(headless.init_headless_dir("linked").is_err());
    vault::junction(&data.join("agy-homes"), &outside);
    assert!(crate::agy::slots::prepare_homes_root(&paths).is_err());
    vault::junction(&data.join("verify"), &outside);
    assert!(crate::agy::slots::AgyStore::new(&paths)
        .isolated_dir("test")
        .is_err());
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
}

#[cfg(windows)]
#[test]
fn windows_junctions_in_targets_or_ancestors_are_rejected() {
    let tmp = tempdir();
    let ordinary = tmp.path().join("ordinary");
    fs::create_dir(&ordinary).unwrap();
    let link = tmp.path().join("junction");
    vault::junction(&link, &ordinary);
    assert!(vault::reject_reparse_or_symlink(&link).is_err());
    assert!(read_bytes(&link.join("missing"), true).is_err());
    assert!(atomic_write(&link.join("nested").join("auth.json"), b"new").is_err());
    assert!(!ordinary.join("nested").exists());
    fs::remove_dir(link).unwrap();
}

#[test]
fn locks_reject_non_files_and_hold_the_same_path_for_shared_and_exclusive_access() {
    let tmp = tempdir();
    let root = tmp.path();
    let path = root.join("operation.lock");
    assert!(OperationLock::acquire_existing_shared(root)
        .unwrap()
        .is_none());
    fs::create_dir(&path).unwrap();
    assert!(matches!(
        OperationLock::acquire(root),
        Err(CoreError::PreflightBlocked { .. })
    ));
    assert!(OperationLock::acquire_existing_shared(root).is_err());
    fs::remove_dir(&path).unwrap();
    let lock = OperationLock::acquire(root).unwrap();
    assert!(OperationLock::acquire_existing_shared(root).is_err());
    #[cfg(windows)]
    assert!(fs::rename(&path, root.join("other")).is_err());
    drop(lock);
    let _shared = OperationLock::acquire_existing_shared(root)
        .unwrap()
        .unwrap();
    assert!(OperationLock::acquire(root).is_err());
}

#[test]
fn headers_and_path_tokens_do_not_leave_trailing_credentials() {
    for text in [
        "Proxy-Authorization: Basic fixture-hidden",
        "Authorization: Digest user=fixture-hidden, realm=example",
        "Cookie: [id] continued=fixture-hidden",
        "apiKey=fixture-hidden",
        "clientSecret=fixture-hidden",
        "x-api-key: fixture-hidden",
        "prefix/1//fixture-hidden",
        "path/ya29.fixture-hidden",
        "path/sk-fixture-hidden",
        "ghp_fixture-hidden",
        "path/ghp_fixture-hidden",
    ] {
        let safe = redact_text(text, &[]);
        assert!(!safe.contains("fixture-hidden"), "{safe}");
        assert_eq!(redact_text(&safe, &[]), safe);
    }
}
