use super::*;
use crate::{
    codex::service::{service_codex, service_codex_status_with},
    paths::Paths,
};
use acct_protocol::ServiceAction;

#[test]
fn checked_shared_capture_distinguishes_saved_new_stale_and_account_swap() {
    use acct_protocol::LoginSaveState::*;
    let f = Fixture::new(StateBackend::Json);
    let live = f.service.home.join("auth.json");
    let current = || {
        f.service
            .list_accounts(None)
            .unwrap()
            .accounts
            .into_iter()
            .find(|a| a.active)
            .unwrap()
    };
    assert_eq!(current().login_save_state, Some(Saved));
    fs::write(&live, auth("gamma", 2)).unwrap();
    let fresh = current();
    assert_eq!(fresh.login_save_state, Some(Unsaved));
    let expected = fresh.login_save_binding.unwrap();
    fs::write(&live, auth("gamma", 3)).unwrap();
    assert!(f.service.save_current_checked("G", &expected).is_err());
    let other = Fixture::new(StateBackend::Json);
    fs::write(other.service.home.join("auth.json"), auth("gamma", 2)).unwrap();
    assert!(other.service.save_current_checked("G", &expected).is_err());
    fs::write(&live, auth("delta", 2)).unwrap();
    assert!(f.service.save_current_checked("G", &expected).is_err());
    fs::write(&live, auth("gamma", 2)).unwrap();
    f.service.save_current_checked("G", &expected).unwrap();
    assert_eq!(current().login_save_state, Some(Saved));
    assert!(f.service.save_current_checked("G", &expected).is_err());
    fs::write(&live, auth("gamma", 1)).unwrap();
    assert_eq!(current().login_save_state, Some(AccountOnly));
    fs::write(&live, auth("gamma", 3)).unwrap();
    assert_eq!(current().login_save_state, Some(AccountOnly));
    assert_eq!(f.service.save_if_new().unwrap(), None);
    let old = auth("gamma", 2);
    assert_eq!(
        f.service.store().load().unwrap().accounts[&parse_auth(&old).unwrap().owner()]
            .raw()
            .unwrap(),
        old
    );
    let mut later: Value = serde_json::from_slice(&auth("gamma", 3)).unwrap();
    later["tokens"]["refresh_token"] =
        serde_json::from_slice::<Value>(&old).unwrap()["tokens"]["refresh_token"].clone();
    fs::write(&live, encode_json(&later).unwrap()).unwrap();
    let changed = current();
    assert_eq!(changed.login_save_state, Some(Changed));
    let binding = changed.login_save_binding.unwrap();
    assert!(f.service.save_current_checked("rename", &binding).is_err());
    let mut later_again = later.clone();
    later_again["tokens"]["access_token"] = json!("fixture-updated-again");
    fs::write(&live, encode_json(&later_again).unwrap()).unwrap();
    assert_eq!(current().login_save_state, Some(Changed));
    assert!(f.service.save_current_checked("G", &binding).is_err());
    fs::write(&live, encode_json(&later).unwrap()).unwrap();
    f.service.save_current_checked("G", &binding).unwrap();
    assert_eq!(current().login_save_state, Some(Saved));
}

#[test]
fn new_shared_slot_can_be_saved_while_current_client_is_running_and_rotating_same_owner() {
    let f = Fixture::new(StateBackend::Json);
    let service = f.restart(StateBackend::Json, || {
        Err(CoreError::blocked(
            "Codex processes are still running. Close them before switching accounts",
        ))
    });
    let old_vault = service.store().load().unwrap();
    let state = f.state();
    let path = service.home.join("auth.json");
    let external_rotation = auth("alpha", 3);
    let grant = auth("gamma", 2);
    let owner = service
        .login_desktop_checked("Gamma", true, None, |stage| {
            assert_ne!(stage, service.home.as_path());
            assert!(stage.starts_with(&service.data));
            // A native client may independently rotate its own grant during login.
            crate::vault::atomic_write(&path, &external_rotation)?;
            crate::vault::atomic_write(&stage.join("auth.json"), &grant)
        })
        .unwrap();
    assert_eq!(owner, parse_auth(&grant).unwrap().owner());
    assert_eq!(fs::read(&path).unwrap(), external_rotation);
    assert_eq!(f.state(), state);
    let new_vault = service.store().load().unwrap();
    assert_eq!(new_vault.accounts.len(), old_vault.accounts.len() + 1);
    for (owner, old) in old_vault.accounts {
        let new = &new_vault.accounts[&owner];
        assert_eq!(new.raw().unwrap(), old.raw().unwrap());
        assert_eq!(new.alias, old.alias);
    }
    let new = &new_vault.accounts[&owner];
    assert_eq!(new.raw().unwrap(), grant);
    assert!(!new.reauth_pending);
    assert!(service.switch("Gamma", SwitchOptions::default()).is_err()); // existing switch protection is unchanged
    assert!(service
        .login_desktop_checked("Gamma", true, None, |_| panic!(
            "occupied alias must not launch"
        ))
        .is_err());
    assert!(service
        .login_desktop_checked("Alpha", false, Some("wrong owner"), |_| panic!(
            "changed expected owner must not launch"
        ))
        .is_err());
}
#[test]
fn new_shared_slot_rejects_current_identity_duplicate_saved_owner_duplicate_grant_and_concurrent_identity_change(
) {
    for scenario in [
        "active",
        "saved",
        "duplicate-live-grant",
        "duplicate-saved-grant",
        "changed",
        "invalid",
        "failure",
    ] {
        let f = Fixture::new(StateBackend::Json);
        let path = f.service.home.join("auth.json");
        let mut grant = serde_json::from_slice::<Value>(&auth(
            match scenario {
                "active" => "alpha",
                "saved" => "beta",
                _ => "gamma",
            },
            2,
        ))
        .unwrap();
        if scenario.starts_with("duplicate") {
            let old = serde_json::from_slice::<Value>(&auth(
                if scenario == "duplicate-live-grant" {
                    "alpha"
                } else {
                    "beta"
                },
                1,
            ))
            .unwrap();
            grant["tokens"]["refresh_token"] = old["tokens"]["refresh_token"].clone();
        }
        let before = f.targets();
        let result = f
            .service
            .login_desktop_checked("Gamma", true, None, |stage| {
                if scenario == "failure" {
                    return Err(CoreError::LoginProviderExit);
                }
                if scenario == "changed" {
                    crate::vault::atomic_write(&path, &auth("delta", 1))?;
                }
                if scenario == "invalid" {
                    crate::vault::atomic_write(&path, b"invalid")?;
                }
                crate::vault::atomic_write(&stage.join("auth.json"), &encode_json(&grant)?)
            });
        assert!(result.is_err(), "{scenario} should be blocked");
        let after = f.targets();
        assert_eq!(after.vault, before.vault);
        assert_eq!(after.state, before.state);
        match scenario {
            "changed" => assert_eq!(after.auth, Some(auth("delta", 1))),
            "invalid" => assert_eq!(after.auth, Some(b"invalid".to_vec())),
            _ => assert_eq!(after.auth, before.auth),
        }
    }
}
#[test]
fn new_shared_slot_rejects_a_refresh_grant_already_used_by_an_independent_cli_home() {
    let f = Fixture::new(StateBackend::Json);
    let root = f.tmp.path().join("isolated");
    fs::create_dir_all(root.join("worker")).unwrap();
    let grant = auth("gamma", 2);
    fs::write(root.join("worker").join("auth.json"), &grant).unwrap();
    let service = f
        .restart(StateBackend::Json, || Ok(()))
        .with_accounts_root(&root);
    let before = f.targets();
    assert!(service
        .login_desktop_checked("Gamma", true, None, |stage| crate::vault::atomic_write(
            &stage.join("auth.json"),
            &grant
        ))
        .is_err());
    assert!(f.targets() == before);
    assert_eq!(
        fs::read(root.join("worker").join("auth.json")).unwrap(),
        grant
    );
}
#[test]
fn desktop_reauthorization_retains_shared_login_and_applies_verified_pending_same_timestamp() {
    for switch_away_first in [false, true] {
        let f = Fixture::new(StateBackend::Json);
        let old = auth("alpha", 1);
        let mut fresh: Value = serde_json::from_slice(&old).unwrap();
        fresh["tokens"]["refresh_token"] = json!("synthetic-fresh-grant-same-timestamp");
        let fresh = encode_json(&fresh).unwrap();
        let shared_home = f.service.home.clone();
        let grant = |bytes: &[u8]| {
            let bytes = bytes.to_vec();
            let shared_home = shared_home.clone();
            move |stage: &Path| {
                assert_ne!(stage, shared_home.as_path());
                crate::vault::atomic_write(&stage.join("auth.json"), &bytes)
            }
        };
        let result = f
            .service
            .login_desktop_with("Alpha", grant(&auth("beta", 2)));
        assert!(matches!(result, Err(CoreError::CredentialInvalid(_))));
        assert_eq!(fs::read(f.service.home.join("auth.json")).unwrap(), old);
        assert_eq!(
            f.service.store().load().unwrap().accounts[&f.a]
                .raw()
                .unwrap(),
            old
        );

        f.service
            .login_desktop_with("Alpha", grant(&fresh))
            .unwrap();
        assert_eq!(fs::read(f.service.home.join("auth.json")).unwrap(), old);
        assert!(f.service.store().load().unwrap().accounts[&f.a].reauth_pending);
        let rows = f.service.list_accounts(None).unwrap().accounts;
        let alpha = rows.iter().find(|row| row.alias == "Alpha").unwrap();
        assert_eq!(alpha.reauth_identity.as_deref(), Some(f.a.as_str()));
        assert_eq!(alpha.reauth_pending, Some(true));
        assert_eq!(
            alpha.login_save_state,
            Some(acct_protocol::LoginSaveState::PendingReauth)
        );
        assert_eq!(f.service.save_if_new().unwrap(), None);
        assert_eq!(
            f.service.store().load().unwrap().accounts[&f.a]
                .raw()
                .unwrap(),
            fresh
        );
        if switch_away_first {
            f.switch("Beta");
            assert!(f.service.store().load().unwrap().accounts[&f.a].reauth_pending);
        }
        f.switch("Alpha");
        assert_eq!(fs::read(f.service.home.join("auth.json")).unwrap(), fresh);
        assert!(!f.service.store().load().unwrap().accounts[&f.a].reauth_pending);
    }
}

#[test]
fn desktop_reauthorization_resolves_incomparable_current_grants_only_for_exact_owner() {
    for (live_missing, saved_missing) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let f = Fixture::new(StateBackend::Json);
        let mut live: Value = serde_json::from_slice(&auth("alpha", 1)).unwrap();
        live["tokens"]["refresh_token"] = json!("synthetic-incomparable-live");
        if live_missing {
            live.as_object_mut().unwrap().remove("last_refresh");
        }
        let live = encode_json(&live).unwrap();
        fs::write(f.service.home.join("auth.json"), &live).unwrap();

        let mut saved: Value = serde_json::from_slice(&auth("alpha", 1)).unwrap();
        if saved_missing {
            saved.as_object_mut().unwrap().remove("last_refresh");
        }
        let saved = encode_json(&saved).unwrap();
        let store = f.service.store();
        let mut vault = store.load().unwrap();
        vault.put_account(&saved, "Alpha", true).unwrap();
        store.save(&vault).unwrap();
        let before = f.targets();

        let result = f.service.login_desktop_with("Beta", |_| {
            panic!("incomparable outgoing other owner must prevent native login")
        });
        assert!(matches!(result, Err(CoreError::PreflightBlocked { .. })));
        assert!(f.targets() == before);
        // An unrelated new account does not archive or replace either incomparable grant.
        assert!(matches!(
            f.service
                .login_desktop_with("New alias", |_| Err(CoreError::LoginProviderExit)),
            Err(CoreError::LoginProviderExit)
        ));
        assert!(f.targets() == before);
        // Both owner ID and exact alias are permitted; a cancelled or mismatched
        // authorization does not alter either saved grant or the shared login.
        assert!(matches!(
            f.service
                .login_desktop_with(&f.a, |_| Err(CoreError::LoginProviderExit)),
            Err(CoreError::LoginProviderExit)
        ));
        assert!(f.targets() == before);
        assert!(matches!(
            f.service.login_desktop_with("Alpha", |stage| {
                crate::vault::atomic_write(&stage.join("auth.json"), &auth("beta", 2))
            }),
            Err(CoreError::CredentialInvalid(_))
        ));
        assert!(f.targets() == before);

        let fresh = auth("alpha", 2);
        f.service
            .login_desktop_with("Alpha", |stage| {
                assert_ne!(stage, f.service.home.as_path());
                crate::vault::atomic_write(&stage.join("auth.json"), &fresh)
            })
            .unwrap();
        let after = f.targets();
        assert!(after.auth == before.auth);
        assert!(after.state == before.state);
        let vault = store.load().unwrap();
        assert!(vault.accounts[&f.a].reauth_pending);
        assert_eq!(vault.accounts[&f.a].raw().unwrap(), fresh);
        assert_eq!(vault.accounts[&f.b].raw().unwrap(), auth("beta", 1));
        f.switch("Alpha");
        assert_eq!(fs::read(f.service.home.join("auth.json")).unwrap(), fresh);
        assert!(!store.load().unwrap().accounts[&f.a].reauth_pending);
    }
}

#[test]
fn source_candidates_enrich_the_workspace_owner_from_the_vault() {
    for kind in [StateBackend::Sqlite, StateBackend::Json] {
        let f = Fixture::new(kind);
        let mut state = f.state();
        // The workspace owner can differ from the account in auth.json.
        state.insert(CONTENT_OWNER.into(), json!(f.b));
        f.set_state(&state);
        assert_eq!(
            json!(f.service.source_candidates().unwrap()),
            json!([{
                "owner": f.b,
                "alias": "Beta",
                "email": "beta@example.test",
                "local_projects": 1,
                "remote_projects": 1,
            }, {
                "owner": f.a,
                "alias": "Alpha",
                "email": "alpha@example.test",
                "local_projects": 1,
                "remote_projects": 1,
            }])
        );
        f.service.remove_account("Beta").unwrap();
        let sources = f.service.source_candidates().unwrap();
        assert_eq!(sources[0].owner, f.b);
        assert_eq!(
            (sources[0].alias.as_ref(), sources[0].email.as_ref()),
            (None, None)
        );
        assert_eq!(sources[1].owner, f.a);
    }
}

#[test]
fn codex_service_status_reports_pid_health_and_handles_missing_or_corrupt_sources() {
    let f = Fixture::new(StateBackend::Sqlite);
    let paths = Paths::from_dirs(
        f.tmp.path().to_owned(),
        f.tmp.path().join("native-vault"),
        Some(f.service.home.clone()),
        None,
    );
    let service = Service::from_paths(&paths).unwrap();
    service.save_current_desktop(Some("Native Alpha")).unwrap();
    let status = || {
        let data = service_codex_status_with(
            &paths,
            || Ok(vec![11, 22]),
            || Some("fixture-version".into()),
        )
        .unwrap();
        assert_eq!(data.action, ServiceAction::Status);
        assert_eq!(data.service.name, "codex");
        assert_eq!(data.version.as_deref(), Some("fixture-version"));
        assert!(data.logs.is_empty());
        let details = data.details.unwrap();
        assert!(data.service.running);
        assert_eq!(details["pids"], json!([11, 22]));
        details
    };

    assert!(matches!(
        service_codex_status_with(&paths, || Err(CoreError::blocked("synthetic unreadable inventory")),
            || panic!("unreadable inventory must stop status before version probing")),
        Err(CoreError::PreflightBlocked { message, details: None }) if message == "synthetic unreadable inventory"
    ));
    let idle = service_codex_status_with(&paths, || Ok(vec![]), || None).unwrap();
    assert!(!idle.service.running && idle.version.is_none());
    assert_eq!(idle.details.unwrap()["pids"], json!([]));
    let details = status();
    assert_eq!(
        details["sources"],
        json!([{
            "owner": f.a,
            "alias": "Native Alpha",
            "email": "alpha@example.test",
            "local_projects": 1,
            "remote_projects": 1,
        }, {
            "owner": f.b,
            "alias": null,
            "email": null,
            "local_projects": 1,
            "remote_projects": 1,
        }])
    );
    assert!(details.get("warnings").is_none());

    let only_json = "c".repeat(64);
    let mut state = State::new();
    state.insert(CONTENT_OWNER.into(), json!(only_json));
    state.insert(workspace::storage_key("future-pref", &f.b), json!(true));
    let json = super::super::state_db::DesktopState::new(&service.home, StateBackend::Json);
    fs::write(json.path, encode_json(&state).unwrap()).unwrap();
    let details = status();
    assert_eq!(details["sources"][0]["owner"], f.a);
    assert_eq!(
        details["json_state"]["sources"],
        json!([{
            "owner": only_json,
            "alias": null,
            "email": null,
            "local_projects": 0,
            "remote_projects": 0,
        }, {
            "owner": f.b,
            "alias": null,
            "email": null,
            "local_projects": 0,
            "remote_projects": 0,
        }])
    );

    fs::remove_file(&service.state.path).unwrap();
    let details = status();
    assert_eq!(details["sources"], json!([]));
    assert!(details.get("warnings").is_none());

    fs::write(&service.state.path, "invalid database").unwrap();
    let details = status();
    assert_eq!(details["sources"], json!([]));
    assert!(details["warnings"][0]
        .as_str()
        .is_some_and(|warning| !warning.is_empty()));
}

#[cfg(windows)]
#[test]
fn windows_desktop_images_exclude_cli_and_other_chatgpt_installations() {
    use super::super::platform::is_desktop_image;

    let standalone =
        [Path::new(r"C:\Users\Test\AppData\Local\Programs\Codex\Codex.exe").to_owned()];
    let codex = Some("OpenAI.Codex_26.1201.5006.0_x64__2p2nqsd0c76g0");
    let spoofed_pub = Some("OpenAI.Codex_26.1201.5006.0_x64__evilpublisher");
    let other = Some("OpenAI.ChatGPT_1.0_x64__2p2nqsd0c76g0");
    let packaged = r"C:\Program Files\WindowsApps\OpenAI.Codex_26.1201.5006.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe";
    let spoofed_packaged = r"C:\Program Files\WindowsApps\OpenAI.Codex_26.1201.5006.0_x64__evilpublisher\app\ChatGPT.exe";
    for (image, package, expected) in [
        (packaged, codex, true),
        (spoofed_packaged, spoofed_pub, false),
        (packaged, None, false),
        (packaged, other, false),
        (
            r"C:\Users\Test\AppData\Local\Programs\Codex\Codex.exe",
            None,
            true,
        ),
        (
            r"\\?\C:\Users\Test\AppData\Local\Programs\Codex\Codex.exe",
            None,
            true,
        ),
        (
            r"C:\Program Files\WindowsApps\OpenAI.Codex_26.1201.5006.0_x64__2p2nqsd0c76g0\app\resources\codex.exe",
            codex,
            false,
        ),
        (
            r"C:\Users\Test\AppData\Local\OpenAI\Codex\bin\79f2a96ec42073e9\codex.exe",
            None,
            false,
        ),
        (
            r"D:\npm\node_modules\@openai\codex\vendor\codex.exe",
            None,
            false,
        ),
        (
            r"C:\Program Files\WindowsApps\OpenAI.ChatGPT_1.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe",
            other,
            false,
        ),
        (
            r"C:\Tools\OpenAI.Codex_1.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe",
            None,
            false,
        ),
    ] {
        assert_eq!(
            is_desktop_image(Path::new(image), &standalone, || Ok(
                package.map(str::to_owned)
            ))
            .unwrap(),
            expected,
            "{image}"
        );
    }
    let error = is_desktop_image(Path::new(packaged), &standalone, || {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    })
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_preflight_detects_deleted_and_uninspectable_desktop_candidates() {
    use super::super::platform::{inspect_linux_process, LinuxInspection::*};
    use std::os::unix::fs::symlink;

    let proc = tempdir();
    let uid = unsafe { libc::geteuid() };
    let status = proc.path().join("status");
    let exe = proc.path().join("exe");
    let known = Path::new("/opt/Codex/codex");
    let inspect = |mode| inspect_linux_process(proc.path(), uid, &[known.to_owned()], mode);
    fs::write(
        &status,
        format!("Name:\tcodex\nState:\tS\nUid:\t{uid}\t{uid}\n"),
    )
    .unwrap();

    symlink(known, &exe).unwrap();
    assert!(inspect(Termination).unwrap());
    fs::remove_file(&exe).unwrap();
    symlink("/opt/Codex/codex (deleted)", &exe).unwrap();
    assert!(inspect(Preflight).unwrap());
    assert!(!inspect(Termination).unwrap());
    let old_install = proc.path().join("old-install");
    fs::create_dir_all(old_install.join("resources")).unwrap();
    fs::write(old_install.join("resources/app.asar"), b"").unwrap();
    let old_binary = old_install.join("codex");
    fs::write(&old_binary, b"").unwrap();
    fs::remove_file(&exe).unwrap();
    symlink(&old_binary, &exe).unwrap();
    assert!(inspect(Preflight).is_err());
    assert!(!inspect(Termination).unwrap());

    fs::remove_file(&exe).unwrap();
    symlink("/usr/bin/codex", &exe).unwrap();
    assert!(!inspect(Preflight).unwrap());

    fs::remove_file(&exe).unwrap();
    symlink("/opt/Codex-old/codex (deleted)", &exe).unwrap();
    assert!(inspect(Preflight).is_err());
    assert!(!inspect(Termination).unwrap());
    fs::remove_file(&exe).unwrap();
    symlink("/tmp/codex (deleted)", &exe).unwrap();
    assert!(!inspect(Preflight).unwrap());
    fs::remove_file(&exe).unwrap();
    assert!(inspect(Preflight).is_err());
    assert!(!inspect(Termination).unwrap());

    fs::write(
        &status,
        format!("Name:\tcodex\nState:\tZ\nUid:\t{uid}\t{uid}\n"),
    )
    .unwrap();
    assert!(!inspect(Preflight).unwrap());
}

#[cfg(target_os = "macos")]
#[test]
fn macos_desktop_image_requires_matching_bundle_metadata() {
    use super::super::platform::is_macos_desktop_image;

    let tmp = tempdir();
    let contents = tmp.path().join("Codex.app/Contents");
    fs::create_dir_all(contents.join("MacOS")).unwrap();
    let image = contents.join("MacOS/Codex");
    for (identifier, executable, expected) in [
        ("com.openai.codex", "Codex", true),
        ("com.openai.chat", "Codex", true),
        ("example.fake", "Codex", false),
        ("com.openai.codex", "Other", false),
    ] {
        fs::write(
            contents.join("Info.plist"),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{identifier}</string>
<key>CFBundleExecutable</key><string>{executable}</string>
</dict></plist>"#
            ),
        )
        .unwrap();
        assert_eq!(is_macos_desktop_image(&image).unwrap(), expected);
    }
}

#[test]
fn macos_codesign_requirement_pins_apple_anchor_bundle_and_team() {
    use super::super::platform::macos_codesign_requirement;

    let requirement = macos_codesign_requirement();
    assert!(requirement.contains("anchor apple generic"));
    assert!(requirement.contains("com.openai.codex"));
    assert!(requirement.contains("com.openai.chat"));
    assert!(requirement.contains("2DC432GLL2"));
}

#[test]
fn codex_service_rejects_unsupported_actions() {
    let tmp = tempdir();
    let paths = Paths::from_dirs(tmp.path().to_owned(), tmp.path().join("data"), None, None);
    for action in [
        ServiceAction::Restart,
        ServiceAction::Logs,
        ServiceAction::Upgrade,
        ServiceAction::EnableLinger,
    ] {
        assert!(matches!(
            service_codex(&paths, action),
            Err(CoreError::InvalidArgs(_))
        ));
    }
}

#[test]
fn round_trip_preserves_catalog_shared_prefs_private_atoms_and_config() {
    for kind in [StateBackend::Json, StateBackend::Sqlite] {
        let f = Fixture::new(kind);
        let config = f.config();
        let original = f.state();
        let mut state = original.clone();
        state.insert(
            workspace::storage_key("selected-project", &f.a),
            json!(LOCAL),
        );
        f.set_state(&state);
        assert_eq!(f.switch("Beta"), (1, 1));
        let mut state = f.state();
        assert_eq!(catalog(&state), catalog(&original));
        assert_eq!(state[CONTENT_OWNER], f.b);
        assert_eq!(active_atoms(&state)[PRIVATE], "b-private");
        assert!(active_atoms(&state)[SECTIONS].get("beta").is_some());
        assert_eq!(
            state[&workspace::storage_key("selected-project", &f.b)],
            LOCAL
        );
        assert_eq!(state[ATOMS]["last_completed_onboarding"], 1794157298);
        assert_eq!(
            state[ATOMS]["electron:onboarding-projectless-completed"],
            true
        );
        assert!(!state.contains_key("queued-follow-ups"));
        assert!(!state.contains_key(&workspace::storage_key(
            "host-id-remote-control-allowed",
            &f.b
        )));
        state.get_mut("local-projects").unwrap()[LOCAL]["name"] = json!("新名称");
        state.get_mut(ATOMS).unwrap()[format!("{EXPANDED_PREFIX}{LOCAL}")] = json!(false);
        f.set_state(&state);
        assert_eq!(f.switch(&f.a), (1, 1));
        let result = f.state();
        assert_eq!(result["local-projects"][LOCAL]["name"], "新名称");
        assert_eq!(
            active_atoms(&result)[&format!("{EXPANDED_PREFIX}{LOCAL}")],
            false
        );
        assert_eq!(active_atoms(&result)[PRIVATE], "a-private");
        assert_eq!(
            result[&workspace::storage_key("host-id-remote-control-allowed", &f.a)],
            json!({"local": true})
        );
        assert_eq!(
            result["untouched-machine-setting"]["value"],
            9007199254740993_u64
        );
        assert_eq!(f.config(), config);
    }
}

#[test]
fn newly_logged_in_owner_uses_current_machine_catalog() {
    let f = Fixture::new(StateBackend::Json);
    let mut state = f.state();
    let old = catalog(&state);
    state.insert(CONTENT_OWNER.into(), json!(f.b));
    state.insert(ATOMS.into(), json!({PRIVATE: "b-private"}));
    f.set_state(&state);
    fs::write(f.service.home.join("auth.json"), auth("beta", 1)).unwrap();
    assert_eq!(f.switch(&f.b), (1, 1));
    assert_eq!(f.state()[CONTENT_OWNER], f.b);
    assert_eq!(catalog(&f.state()), old);
}

#[test]
fn global_catalog_preserves_all_accounts_and_cloud_backings() {
    let f = Fixture::new(StateBackend::Json);
    let mut state = f.state();
    state.get_mut("local-projects").unwrap()["destination-only"] =
        json!({"id": "destination-only", "rootPaths": ["D:/B"]});
    state.get_mut("local-projects").unwrap()["g-p-alpha"] =
        json!({"id": "g-p-alpha", "rootPaths": []});
    state.get_mut("local-projects").unwrap()[LOCAL]["chatGptBacking"] =
        json!({"projectId": "g-p-alpha"});
    state.get_mut("thread-project-assignments").unwrap()["private"] =
        json!({"projectKind":"cloud", "projectId":"g-p-alpha"});
    state.get_mut("thread-project-assignments").unwrap()["b-thread"] =
        json!({"projectKind":"local", "projectId":"destination-only"});
    state.get_mut(&format!("{OWNER_ATOMS}{}", f.a)).unwrap()
        ["sidebar-project-expanded-v1-chatgpt:g-p-alpha"] = json!(true);
    state.get_mut(&format!("{OWNER_ATOMS}{}", f.b)).unwrap()
        ["sidebar-project-expanded-v1-chatgpt:g-p-beta"] = json!(true);
    let before = catalog(&state);
    f.set_state(&state);
    assert_eq!(f.switch(&f.b), (2, 1));
    assert_eq!(catalog(&f.state()), before);
    assert!(!active_atoms(&f.state()).contains_key("sidebar-project-expanded-v1-chatgpt:g-p-alpha"));
    assert_eq!(
        active_atoms(&f.state())["sidebar-project-expanded-v1-chatgpt:g-p-beta"],
        true
    );
    assert_eq!(active_atoms(&f.state())["sidebar-width"], 296.5);
}

#[test]
fn removed_projects_and_unassigned_threads_never_return_from_vault_or_old_json() {
    for kind in [StateBackend::Sqlite, StateBackend::Json] {
        let f = Fixture::new(kind);
        f.switch("Beta");
        let mut state = f.state();
        if kind == StateBackend::Sqlite {
            fs::write(
                f.service.home.join(".codex-global-state.json"),
                encode_json(&state).unwrap(),
            )
            .unwrap();
        }
        state.insert("local-projects".into(), json!({}));
        state.insert("project-order".into(), json!([REMOTE]));
        state.insert("pinned-project-ids".into(), json!([]));
        state
            .get_mut("thread-project-assignments")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("thread-demo");
        f.set_state(&state);
        assert_eq!(f.switch("Alpha"), (0, 1));
        assert!(f.state()["thread-project-assignments"]
            .get("thread-demo")
            .is_none());
        assert_eq!(f.state()["pinned-project-ids"], json!([]));
        assert_eq!(f.switch("Beta"), (0, 1));
        state = f.state();
        state.insert("remote-projects".into(), json!([]));
        state.insert("thread-project-assignments".into(), json!({}));
        f.set_state(&state);
        assert_eq!(f.service.inspect().unwrap().shared, (0, 0));
        assert_eq!(f.switch("Alpha"), (0, 0));
    }
}

fn desktop_intent_request(alias: &str, apply_saved: bool) -> acct_protocol::SwitchIntentRequest {
    acct_protocol::SwitchIntentRequest {
        scope: acct_protocol::SwitchScope::Desktop,
        target_alias: alias.into(),
        source_owner: None,
        state_backend: None,
        apply_saved,
    }
}

#[test]
fn switch_intent_archives_unsaved_current_on_both_backends() {
    use crate::app::switch_intent::Check;
    for kind in [StateBackend::Json, StateBackend::Sqlite] {
        let f = Fixture::new(kind);
        let live = auth("unsaved", 1);
        let unsaved_owner = parse_auth(&live).unwrap().owner();
        fs::write(f.service.home.join("auth.json"), &live).unwrap();
        let before = f.targets();
        let request = desktop_intent_request("Beta", false);
        let mut preview = Check::test_prepare(&request);
        let result = f.service.switch_intent(&mut preview).unwrap();
        assert!(result.dry_run);
        assert_eq!(result.state_backend, Some(kind));
        assert!(f.targets() == before);
        assert!(!f.service.journal().pending().unwrap());
        let mut commit = preview.into_test_commit();
        let result = f.service.switch_intent(&mut commit).unwrap();
        assert!(!result.dry_run);
        assert_eq!(f.service.current().unwrap().unwrap().owner(), f.b);
        assert_eq!(
            f.service.store().load().unwrap().accounts[&unsaved_owner]
                .raw()
                .unwrap(),
            live
        );
        assert!(!f.service.journal().pending().unwrap());
    }
}

#[test]
fn switch_intent_requires_explicit_same_owner_pending_and_freezes_grant_version() {
    use crate::app::switch_intent::Check;
    let f = Fixture::new(StateBackend::Json);
    for request in [
        desktop_intent_request("Alpha", false),
        desktop_intent_request("Alpha", true),
        desktop_intent_request(&f.b, false),
    ] {
        let before = f.targets();
        assert!(f
            .service
            .switch_intent(&mut Check::test_prepare(&request))
            .is_err());
        assert!(f.targets() == before);
    }
    let live = fs::read(f.service.home.join("auth.json")).unwrap();
    let saved = auth("alpha", 2);
    f.service
        .login_desktop_with("Alpha", |stage| {
            crate::vault::atomic_write(&stage.join("auth.json"), &saved)
        })
        .unwrap();
    assert!(f.service.store().load().unwrap().accounts[&f.a].reauth_pending);
    let before = f.targets();
    let ordinary = desktop_intent_request("Alpha", false);
    assert!(f
        .service
        .switch_intent(&mut Check::test_prepare(&ordinary))
        .is_err());
    assert!(f.targets() == before);
    let request = desktop_intent_request("Alpha", true);
    let mut preview = Check::test_prepare(&request);
    assert!(f.service.switch_intent(&mut preview).unwrap().dry_run);
    assert!(f.targets() == before);
    // Simulate an external replacement of the saved pending authorization.
    let newer = auth("alpha", 3);
    let store = f.service.store();
    let mut vault = store.load().unwrap();
    vault.accounts.get_mut(&f.a).unwrap().auth =
        base64::engine::general_purpose::STANDARD.encode(&newer);
    store.save(&vault).unwrap();
    let changed = f.targets();
    let mut commit = preview.into_test_commit();
    assert!(f.service.switch_intent(&mut commit).is_err());
    assert!(f.targets() == changed);
    assert_eq!(fs::read(f.service.home.join("auth.json")).unwrap(), live);
    assert!(!f.service.journal().pending().unwrap());
    let mut preview = Check::test_prepare(&request);
    f.service.switch_intent(&mut preview).unwrap();
    f.service
        .switch_intent(&mut preview.into_test_commit())
        .unwrap();
    assert_eq!(fs::read(f.service.home.join("auth.json")).unwrap(), newer);
    assert!(!store.load().unwrap().accounts[&f.a].reauth_pending);
}

#[test]
fn switch_intent_allows_different_owner_pending_only_as_ordinary_switch() {
    use crate::app::switch_intent::Check;
    let f = Fixture::new(StateBackend::Json);
    let saved = auth("beta", 2);
    f.service
        .login_desktop_with("Beta", |stage| {
            crate::vault::atomic_write(&stage.join("auth.json"), &saved)
        })
        .unwrap();
    let before = f.targets();
    let wrong = desktop_intent_request("Beta", true);
    assert!(f
        .service
        .switch_intent(&mut Check::test_prepare(&wrong))
        .is_err());
    assert!(f.targets() == before);
    let request = desktop_intent_request("Beta", false);
    let mut preview = Check::test_prepare(&request);
    f.service.switch_intent(&mut preview).unwrap();
    f.service
        .switch_intent(&mut preview.into_test_commit())
        .unwrap();
    assert_eq!(fs::read(f.service.home.join("auth.json")).unwrap(), saved);
    assert!(!f.service.store().load().unwrap().accounts[&f.b].reauth_pending);
}

#[test]
fn switch_intent_rejects_current_target_workspace_config_or_physical_home_drift() {
    use crate::app::switch_intent::Check;
    for change in ["current", "target", "source", "config", "home"] {
        let f = Fixture::new(StateBackend::Json);
        if change == "source" {
            // The effective default workspace source is the active workspace,
            // not this unsaved authorization owner with no saved workspace.
            fs::write(f.service.home.join("auth.json"), auth("unsaved", 1)).unwrap();
        }
        let request = desktop_intent_request("Beta", false);
        let mut preview = Check::test_prepare(&request);
        f.service.switch_intent(&mut preview).unwrap();
        match change {
            "current" => {
                let old: Value = serde_json::from_slice(&auth("alpha", 1)).unwrap();
                let mut fresh: Value = serde_json::from_slice(&auth("alpha", 2)).unwrap();
                fresh["tokens"]["refresh_token"] = old["tokens"]["refresh_token"].clone();
                fs::write(
                    f.service.home.join("auth.json"),
                    encode_json(&fresh).unwrap(),
                )
                .unwrap();
            }
            "target" => {
                let store = f.service.store();
                let mut vault = store.load().unwrap();
                vault.put_account(&auth("beta", 2), "Beta", true).unwrap();
                store.save(&vault).unwrap();
            }
            "source" => f.set_state(&make_state(&f.b, &f.a)),
            "config" => fs::write(
                f.service.home.join("config.toml"),
                b"# external synthetic configuration\n",
            )
            .unwrap(),
            "home" => {
                let before = f.targets();
                let config = f.config().unwrap();
                let original_home = f.tmp.path().join("retained-original-home");
                fs::rename(&f.service.home, &original_home).unwrap();
                fs::create_dir(&f.service.home).unwrap();
                for name in ["auth.json", "config.toml", ".codex-global-state.json"] {
                    fs::copy(original_home.join(name), f.service.home.join(name)).unwrap();
                }
                File::options()
                    .write(true)
                    .open(f.service.home.join("config.toml"))
                    .unwrap()
                    .set_times(FileTimes::new().set_modified(config.1))
                    .unwrap();
                assert!(f.targets() == before);
                assert_eq!(f.config().unwrap(), config);
            }
            _ => unreachable!(),
        }
        let changed = f.targets();
        let mut commit = preview.into_test_commit();
        assert!(
            f.service.switch_intent(&mut commit).is_err(),
            "accepted changed {change}"
        );
        assert!(f.targets() == changed);
        assert!(!f.service.journal().pending().unwrap());
    }
}

#[test]
fn switch_intent_rejects_effective_backend_change_when_request_used_default() {
    use crate::{app::switch_intent::Check, codex::state_db::DesktopState};
    let f = Fixture::new(StateBackend::Sqlite);
    let alternate = DesktopState::new(&f.service.home, StateBackend::Json);
    let alternate_bytes = encode_json(&f.state()).unwrap();
    fs::write(&alternate.path, &alternate_bytes).unwrap();
    let request = desktop_intent_request("Beta", false);
    let before = f.targets();
    let mut preview = Check::test_prepare(&request);
    assert_eq!(
        f.service.switch_intent(&mut preview).unwrap().state_backend,
        Some(StateBackend::Sqlite)
    );
    let other = f.restart(StateBackend::Json, || Ok(()));
    assert!(other
        .switch_intent(&mut preview.into_test_commit())
        .is_err());
    assert!(f.targets() == before);
    assert_eq!(fs::read(&alternate.path).unwrap(), alternate_bytes);
    assert!(!other.journal().pending().unwrap());
}

#[test]
fn active_refresh_is_kept_for_same_account_and_when_switching_away() {
    let f = Fixture::new(StateBackend::Json);
    let current = f.service.home.join("auth.json");
    let within_grant = |generation| {
        let mut raw: Value = serde_json::from_slice(&auth("alpha", generation)).unwrap();
        raw["tokens"]["refresh_token"] = serde_json::from_slice::<Value>(&auth("alpha", 1))
            .unwrap()["tokens"]["refresh_token"]
            .clone();
        encode_json(&raw).unwrap()
    };
    fs::write(&current, within_grant(2)).unwrap();
    f.switch("Alpha");
    assert_eq!(fs::read(&current).unwrap(), within_grant(2));
    fs::write(&current, within_grant(3)).unwrap();
    f.switch("Beta");
    f.switch("Alpha");
    assert_eq!(fs::read(current).unwrap(), within_grant(3));
}

#[test]
fn stale_import_and_save_are_refused() {
    let f = Fixture::new(StateBackend::Json);
    let current = f.service.home.join("auth.json");
    let stale = f.tmp.path().join("stale.json");
    fs::write(&current, auth("alpha", 2)).unwrap();
    f.service.save_current_desktop(Some("Alpha new")).unwrap();
    fs::write(&stale, auth("alpha", 1)).unwrap();
    assert_eq!(
        f.service
            .import_account(&stale, None)
            .unwrap_err()
            .exit_code() as u8,
        3
    );
    fs::copy(&stale, current).unwrap();
    assert_eq!(
        f.service
            .save_current_desktop(None)
            .unwrap_err()
            .exit_code() as u8,
        3
    );
    assert_eq!(
        f.service.store().load().unwrap().accounts[&f.a]
            .raw()
            .unwrap(),
        auth("alpha", 2)
    );
}

#[test]
fn desktop_account_management_writes_only_the_vault() {
    let f = Fixture::new(StateBackend::Json);
    let native = Service::new(&f.service.home, &f.tmp.path().join("native-vault")).unwrap();
    let home_before = f.targets();
    let owner = native
        .import_account(&native.home.join("auth.json"), Some("我的账号"))
        .unwrap();
    assert_eq!(native.verify("我的账号").unwrap().owner(), owner);
    native.rename_account(&owner, "Renamed").unwrap();
    assert_eq!(
        native.list_accounts(None).unwrap().accounts[0].alias,
        "Renamed"
    );
    #[cfg(windows)]
    assert!(serde_json::from_slice::<Value>(&fs::read(native.store().path).unwrap()).is_err());
    native.remove_account("Renamed").unwrap();
    assert!(native.verify("Renamed").is_err());
    assert!(f.targets() == home_before);
}

#[test]
fn process_guard_blocks_both_backends_and_dry_run_writes_no_targets() {
    for kind in [StateBackend::Json, StateBackend::Sqlite] {
        let f = Fixture::new(kind);
        let before = f.targets();
        let blocked = f.restart(kind, || Err(CoreError::blocked("running")));
        assert_eq!(
            blocked
                .switch("Beta", SwitchOptions::default())
                .err()
                .unwrap()
                .exit_code() as u8,
            3
        );
        let plan = f
            .service
            .switch(
                "Beta",
                SwitchOptions {
                    dry_run: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(plan.shared, (1, 1));
        assert!(plan.data.dry_run);
        assert!(f.targets() == before);
        assert!(!f.service.journal().pending().unwrap());
        assert!(!f.service.data.join("backups").exists());
    }
}

#[test]
fn malformed_json_and_unsupported_state_are_rejected_without_writes() {
    let f = Fixture::new(StateBackend::Json);
    let state = f.state();
    for (key, value) in [
        (CONTENT_OWNER.into(), json!("bad")),
        (format!("{OWNER_ATOMS}{}", f.b), json!([])),
        ("electron-account-renderer-state-v1".into(), json!({})),
    ] {
        let mut state = state.clone();
        state.insert(key, value);
        f.set_state(&state);
        let before = f.targets();
        assert!(f.service.switch("Beta", SwitchOptions::default()).is_err());
        assert!(f.targets() == before);
    }
    fs::write(&f.service.state.path, br#"{"bad":"#).unwrap();
    let before = f.targets();
    assert!(f.service.switch("Beta", SwitchOptions::default()).is_err());
    assert!(f.targets() == before);
    assert!(!f.service.journal().pending().unwrap());
}

#[test]
fn target_identity_mismatch_is_rejected() {
    let f = Fixture::new(StateBackend::Json);
    let store = f.service.store();
    let mut vault = store.load().unwrap();
    vault.accounts.get_mut(&f.b).unwrap().auth = vault.accounts[&f.a].auth.clone();
    store.save(&vault).unwrap();
    let before = f.targets();
    assert_eq!(
        f.service
            .switch("Beta", SwitchOptions::default())
            .err()
            .unwrap()
            .exit_code() as u8,
        4
    );
    assert!(f.targets() == before);
}

#[test]
fn opaque_scoped_preferences_stay_put_and_invalid_source_is_refused() {
    let f = Fixture::new(StateBackend::Json);
    let unknown = format!("electron-owner-value:future-pref:{}", f.b);
    let mut state = f.state();
    state.insert(unknown.clone(), json!(true));
    f.set_state(&state);
    let missing = "c".repeat(64);
    assert_eq!(
        f.service
            .switch(
                "Beta",
                SwitchOptions {
                    source_owner: Some(&missing),
                    ..Default::default()
                }
            )
            .err()
            .unwrap()
            .exit_code() as u8,
        3
    );
    let result = f
        .service
        .switch(
            "Beta",
            SwitchOptions {
                source_owner: Some(&f.a),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(result.source_owner, f.a);
    assert_eq!(result.shared, (1, 1));
    assert_eq!(f.state()[&unknown], true);
    assert!(!f
        .state()
        .contains_key(&format!("electron-owner-value:future-pref:{}", f.a)));
}

#[test]
fn live_atoms_win_and_drafts_are_cleared_only_when_switching_owner() {
    let f = Fixture::new(StateBackend::Json);
    let state = f.state();
    f.switch("Alpha");
    assert_eq!(
        f.state()[ATOMS]["prompt-history"],
        state[ATOMS]["prompt-history"]
    );
    assert_eq!(
        f.state()[ATOMS]["composer-prompt-drafts-v2"],
        state[ATOMS]["composer-prompt-drafts-v2"]
    );
    assert_eq!(f.state()["queued-follow-ups"], state["queued-follow-ups"]);
    let mut state = f.state();
    state.get_mut(ATOMS).unwrap()["sidebar-width"] = json!(410);
    state.get_mut(ATOMS).unwrap()[PRIVATE] = json!("fresh-a");
    f.set_state(&state);
    f.switch("Beta");
    let state = f.state();
    for key in ["prompt-history", "composer-prompt-drafts-v2"] {
        for scope in [
            ATOMS.into(),
            format!("{OWNER_ATOMS}{}", f.a),
            format!("{OWNER_ATOMS}{}", f.b),
        ] {
            assert!(state[&scope].get(key).is_none());
        }
    }
    assert_eq!(active_atoms(&state)["sidebar-width"], 410);
    assert_eq!(active_atoms(&state)[PRIVATE], "b-private");
    f.switch("Alpha");
    assert_eq!(active_atoms(&f.state())[PRIVATE], "fresh-a");
}

#[test]
fn preferences_use_native_owner_keys_and_permissions_remain_private() {
    let f = Fixture::new(StateBackend::Json);
    let mut state = f.state();
    let key = workspace::storage_key;
    state.insert("selected-project".into(), json!(LOCAL));
    state.insert(
        "host-id-remote-control-allowed".into(),
        json!({"local":false}),
    );
    state.insert(key("selected-remote-host-id", &f.a), json!("host-a"));
    state.insert(
        key("project-writable-roots", &f.a),
        json!({LOCAL:["D:/private"]}),
    );
    state.insert(
        key("app-server-pending-project-deletions-by-host", &f.a),
        json!({"local":["private-deletion"]}),
    );
    state.insert(
        key("host-id-remote-control-allowed", &f.b),
        json!({"local":false}),
    );
    state.insert(
        key("thread-workspace-root-hints", &f.a),
        json!({"g-p-a": "private", LOCAL: "shared"}),
    );
    state.insert(
        key("thread-workspace-root-hints", &f.b),
        json!({"g-p-b":"destination-private"}),
    );
    f.set_state(&state);
    f.switch("Beta");
    let state = f.state();
    assert!(!state.contains_key("selected-project"));
    assert!(!state.contains_key("host-id-remote-control-allowed"));
    for owner in [&f.a, &f.b] {
        assert_eq!(state[&key("selected-project", owner)], LOCAL);
    }
    assert_eq!(state[&key("selected-remote-host-id", &f.b)], "host-a");
    assert_eq!(
        state[&key("host-id-remote-control-allowed", &f.a)],
        json!({"local":true})
    );
    assert_eq!(
        state[&key("host-id-remote-control-allowed", &f.b)],
        json!({"local":false})
    );
    assert_eq!(
        state[&key("thread-workspace-root-hints", &f.b)],
        json!({"g-p-b":"destination-private", LOCAL:"shared"})
    );
    for private in [
        "project-writable-roots",
        "app-server-pending-project-deletions-by-host",
    ] {
        assert!(!state.contains_key(&key(private, &f.b)));
    }
}

#[test]
fn workspace_preparation_from_synthetic_replica_is_read_only() {
    let f = Fixture::new(StateBackend::Sqlite);
    let original = f.service.state.read().unwrap().unwrap();
    let state = f.state();
    let a = parse_auth(&auth("fixture-a", 1)).unwrap();
    let b = parse_auth(&auth("fixture-b", 1)).unwrap();
    let choices = workspace::candidates(&state).unwrap();
    let (owner, local, remote) = &choices[0];
    let result = workspace::prepare(&state, &a, &b, Some(owner)).unwrap();
    assert_eq!(workspace::counts(&result.workspace), (*local, *remote));
    assert_eq!(result.state[CONTENT_OWNER], b.owner());
    assert_eq!(f.service.state.read().unwrap().unwrap(), original);
}

#[test]
fn commit_error_at_auth_stage_restores_exact_bytes() {
    for kind in [StateBackend::Sqlite, StateBackend::Json] {
        let f = Fixture::new(kind);
        let before = f.targets();
        let service = f.restart(
            kind,
            on_guard(4, || {
                Err(std::io::Error::other("injected write failure").into())
            }),
        );
        assert_eq!(
            service
                .switch("Beta", SwitchOptions::default())
                .err()
                .unwrap()
                .exit_code() as u8,
            1
        );
        assert!(f.targets() == before);
        assert!(!f.service.journal().pending().unwrap());
    }
}

#[test]
fn recovery_rolls_back_state_and_auth_but_finalizes_committed_vault() {
    for kind in [StateBackend::Sqlite, StateBackend::Json] {
        for stage in [4, 5, 6] {
            let f = Fixture::new(kind);
            let before = f.targets();
            let config = f.config();
            f.crash_after(stage);
            let interrupted = f.targets();
            assert!(interrupted != before);
            // A real interrupted switch fences the native home independently
            // of its journal/data directory. Only the original owner recovers.
            let foreign = Service::with_options(
                &f.service.home,
                &f.tmp.path().join("foreign-recovery"),
                kind,
                Arc::new(NoopTestCrypto),
                || Ok(()),
            )
            .unwrap();
            assert_eq!(foreign.recover().unwrap_err().code(), "RECOVERY_REQUIRED");
            assert!(f.targets() == interrupted);
            let alternate = if kind == StateBackend::Sqlite {
                StateBackend::Json
            } else {
                StateBackend::Sqlite
            };
            let restarted = f.restart(alternate, || Ok(()));
            let err = restarted
                .switch(
                    "Beta",
                    SwitchOptions {
                        dry_run: true,
                        ..Default::default()
                    },
                )
                .err()
                .unwrap();
            assert_eq!(err.code(), "RECOVERY_REQUIRED");
            assert!(restarted.recover().unwrap().recovered);
            assert!(f.targets() == if stage == 6 { interrupted } else { before });
            assert_eq!(f.config(), config);
            assert!(!restarted.journal().pending().unwrap());
            assert!(!foreign.recover().unwrap().recovered);
        }
    }
}

#[test]
fn legacy_recovery_fences_before_rollback_and_preserves_ownership_after_partial_failure() {
    use crate::native_lock::NativeResource;
    let f = Fixture::new(StateBackend::Json);
    let original = f.targets();
    f.crash_after(5);
    let interrupted = f.targets();
    assert_ne!(interrupted.auth, original.auth);
    let resource = NativeResource::directory(&f.service.home).unwrap();
    let native = f.service.native_acquire(false).unwrap();
    // Model a journal produced before native fences existed.
    native.clear_pending_for(&resource).unwrap();
    let journal = f.service.journal();
    let old_journal = fs::read(&journal.path).unwrap();
    // A failed fence hook must prevent even the first rollback write.
    assert!(journal
        .recover(&f.service.home, &f.service.store().path, false, || {
            Err(CoreError::blocked("synthetic fence setup failure"))
        })
        .is_err());
    assert!(f.targets() == interrupted);
    assert_eq!(fs::read(&journal.path).unwrap(), old_journal);
    // After recording ownership, inject external drift in the last target.
    // Recovery restores auth before reaching that drift; the fence must survive.
    let state_path = &f.service.state.path;
    let drift = br#"{"synthetic-external-change":true}"#;
    let error = journal
        .recover(&f.service.home, &f.service.store().path, false, || {
            native.mark_pending_for(&resource)?;
            fs::write(state_path, drift)?;
            Ok(())
        })
        .unwrap_err();
    assert_eq!(error.code(), "RECOVERY_REQUIRED");
    assert_eq!(f.targets().auth, original.auth);
    assert_eq!(fs::read(state_path).unwrap(), drift);
    assert_eq!(fs::read(&journal.path).unwrap(), old_journal);
    drop(native);
    let foreign = Service::with_options(
        &f.service.home,
        &f.tmp.path().join("foreign-legacy-recovery"),
        StateBackend::Json,
        Arc::new(NoopTestCrypto),
        || Ok(()),
    )
    .unwrap();
    assert_eq!(foreign.recover().unwrap_err().code(), "RECOVERY_REQUIRED");
    fs::write(state_path, interrupted.state.unwrap()).unwrap();
    assert!(f.service.recover().unwrap().recovered);
    assert!(f.targets() == original);
    assert!(!foreign.recover().unwrap().recovered);
}

#[test]
fn legacy_wrong_home_journal_does_not_fence_the_requested_home() {
    use crate::native_lock::NativeResource;
    let f = Fixture::new(StateBackend::Json);
    f.crash_after(4);
    let snapshot = f.targets();
    let resource = NativeResource::directory(&f.service.home).unwrap();
    let native = f.service.native_acquire(false).unwrap();
    native.clear_pending_for(&resource).unwrap();
    drop(native);
    let path = f.service.journal().path;
    let original = fs::read(&path).unwrap();
    let mut wrong: Value = serde_json::from_slice(&original).unwrap();
    wrong["home"] = json!("different legacy home");
    let wrong = encode_json(&wrong).unwrap();
    fs::write(&path, &wrong).unwrap();
    assert_eq!(f.service.recover().unwrap_err().code(), "RECOVERY_REQUIRED");
    assert!(f.targets() == snapshot);
    assert_eq!(fs::read(&path).unwrap(), wrong);
    let foreign = Service::with_options(
        &f.service.home,
        &f.tmp.path().join("foreign-unfenced-home"),
        StateBackend::Json,
        Arc::new(NoopTestCrypto),
        || Ok(()),
    )
    .unwrap();
    // A foreign data directory must not inherit ownership of an unrelated journal.
    assert!(!foreign.recover().unwrap().recovered);
    fs::write(&path, original).unwrap();
    // The actual Service entry also accepts a valid pre-A4 journal.
    assert!(f.service.recover().unwrap().recovered);
}

#[test]
fn external_change_blocks_recovery_before_any_target_is_overwritten() {
    for kind in [StateBackend::Json, StateBackend::Sqlite] {
        let f = Fixture::new(kind);
        f.crash_after(5);
        let mut state = f.state();
        state.insert("external-update".into(), json!(true));
        f.set_state(&state);
        let before = f.targets();
        let journal = fs::read(f.service.journal().path).unwrap();
        assert_eq!(f.service.recover().unwrap_err().code(), "RECOVERY_REQUIRED");
        assert!(f.targets() == before);
        assert_eq!(fs::read(f.service.journal().path).unwrap(), journal);
    }
}

#[test]
fn external_change_during_failed_switch_preserves_journal_and_foreign_state() {
    let f = Fixture::new(StateBackend::Json);
    let path = f.service.state.path.clone();
    let config = f.config();
    let service = f.restart(
        StateBackend::Json,
        on_guard(4, move || {
            fs::write(&path, br#"{"external-update":true}"#)?;
            Ok(())
        }),
    );
    let err = service
        .switch("Beta", SwitchOptions::default())
        .err()
        .unwrap();
    assert_eq!(err.code(), "RECOVERY_REQUIRED");
    assert_eq!(
        fs::read(&f.service.state.path).unwrap(),
        br#"{"external-update":true}"#
    );
    assert_eq!(f.config(), config);
    assert!(f.service.journal().pending().unwrap());
}

#[test]
fn v1_json_journal_recovers_even_with_sqlite_selected() {
    let f = Fixture::new(StateBackend::Json);
    let before = f.targets();
    f.crash_after(4);
    let path = f.service.journal().path;
    let mut journal: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    journal["version"] = json!(1);
    journal.as_object_mut().unwrap().remove("state_backend");
    fs::write(path, encode_json(&journal).unwrap()).unwrap();
    let restarted = f.restart(StateBackend::Sqlite, || Ok(()));
    assert!(restarted.recover().unwrap().recovered);
    assert!(f.targets() == before);
    assert!(!restarted.state.path.exists());
}

#[test]
fn malformed_or_wrong_home_journal_is_preserved() {
    let f = Fixture::new(StateBackend::Json);
    f.crash_after(4);
    let before = f.targets();
    let path = f.service.journal().path;
    let journal: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut wrong = journal.clone();
    wrong["home"] = json!("different");
    let mut incomplete = journal;
    incomplete["old"].as_object_mut().unwrap().remove("auth");
    for bad in [wrong, incomplete] {
        let encoded = encode_json(&bad).unwrap();
        fs::write(&path, &encoded).unwrap();
        assert_eq!(f.service.recover().unwrap_err().code(), "RECOVERY_REQUIRED");
        assert_eq!(fs::read(&path).unwrap(), encoded);
        assert!(f.targets() == before);
    }
}

#[test]
fn config_mtime_drift_during_preflight_and_commit_blocks_switch() {
    for stage in [2, 4, 6] {
        let f = Fixture::new(StateBackend::Sqlite);
        let before = f.targets();
        let original = f.config();
        let config = f.service.home.join("config.toml");
        let service = f.restart(
            StateBackend::Sqlite,
            on_guard(stage, move || {
                change_mtime(&config);
                Ok(())
            }),
        );
        assert_eq!(
            service
                .switch("Beta", SwitchOptions::default())
                .err()
                .unwrap()
                .exit_code() as u8,
            3
        );
        assert!(f.targets() == before);
        assert!(!f.service.journal().pending().unwrap());
        assert_eq!(f.config().unwrap().0, CONFIG);
        assert_ne!(f.config(), original);
    }
}

#[test]
fn backups_are_bounded_to_the_ten_most_recent_switches() {
    let f = Fixture::new(StateBackend::Json);
    for count in 0..12 {
        f.switch(if count % 2 == 0 { "Beta" } else { "Alpha" });
    }
    let backups = fs::read_dir(f.service.data.join("backups"))
        .unwrap()
        .count();
    assert_eq!(backups, 10);
}

#[test]
fn desktop_activation_refuses_grant_owned_by_headless_even_with_changed_owner_metadata() {
    let mut f = Fixture::new(StateBackend::Sqlite);
    let root = f.tmp.path().join("headless");
    let home = root.join("slot");
    fs::create_dir_all(&home).unwrap();
    let mut other: Value = serde_json::from_slice(&auth("different-owner", 1)).unwrap();
    let archived: Value = serde_json::from_slice(&auth("beta", 1)).unwrap();
    other["tokens"]["refresh_token"] = archived["tokens"]["refresh_token"].clone();
    fs::write(home.join("auth.json"), encode_json(&other).unwrap()).unwrap();
    f.service = f
        .restart(StateBackend::Sqlite, || Ok(()))
        .with_accounts_root(&root);
    let before = f.targets();
    assert!(matches!(
        f.service.switch("Beta", SwitchOptions::default()),
        Err(CoreError::PreflightBlocked { .. })
    ));
    assert!(f.targets() == before);
    assert!(!f.service.journal().pending().unwrap());
}

#[test]
fn managed_desktop_native_quota_never_assigns_current_owner_to_rollout_cache() {
    use acct_protocol::{AccountScope, CodexQuotaEntry, CodexQuotaSource};
    let f = Fixture::new(StateBackend::Json);
    let row = CodexQuotaEntry {
        alias: "Alpha".into(),
        scope: AccountScope::Desktop,
        codex_home: crate::journal::home_string(&f.service.home),
        quota_identity: None,
        email: None,
        plan: None,
        source: CodexQuotaSource::RolloutCache,
        snapshot_at: Some("2026-12-01T00:00:00Z".into()),
        ordinary_usage_allowed: None,
        rate_limit_reset_credits: None,
        windows: acct_protocol::CodexQuotaWindows {
            five_hour: Some(acct_protocol::QuotaWindow {
                remaining_pct: 37.0,
                reset_at: None,
                reset_in_secs: None,
            }),
            seven_day: None,
        },
        fallback_reason: Some("synthetic native failure".into()),
        error: None,
    };
    let path = f.service.home.join("auth.json");
    let before = fs::read(&path).unwrap();
    // An exact no-dispatch receipt must not acquire a permanent fence, even
    // if it also carries historical quota.
    let not_started =
        CoreError::ProviderNotStarted("synthetic unavailable native executable".into())
            .error_info();
    for _ in 0..2 {
        let unavailable = f
            .service
            .query_native_with("Alpha", &f.service.home, |_| CodexQuotaEntry {
                error: Some(not_started.clone()),
                ..row.clone()
            })
            .unwrap();
        assert_eq!(unavailable.error, Some(not_started.clone()));
        assert_eq!(unavailable.source, row.source);
        assert_eq!(unavailable.windows, row.windows);
        assert_eq!(unavailable.fallback_reason, row.fallback_reason);
        assert_eq!(fs::read(&path).unwrap(), before);
    }
    let cached = f
        .service
        .query_native_with("Alpha", &f.service.home, |_| row.clone())
        .unwrap();
    assert!(cached.quota_identity.is_none());
    assert_eq!(cached.source, row.source);
    assert_eq!(cached.windows, row.windows);
    assert_eq!(cached.snapshot_at, row.snapshot_at);
    let error = cached.error.as_ref().unwrap();
    assert_eq!(error.code, "RECOVERY_REQUIRED");
    assert!(error.message.contains("original shared Codex task"));
    assert!(error.message.contains("not a new result"));
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(cached
        .fallback_reason
        .as_deref()
        .unwrap()
        .contains("remains fenced"));
    assert!(f
        .service
        .query_native_with("Alpha", &f.service.home, |_| panic!(
            "uncertain original grant must not reach provider"
        ))
        .is_err());
    let fresh = Fixture::new(StateBackend::Json);
    let live = fresh
        .service
        .query_native_with("Alpha", &fresh.service.home, |_| CodexQuotaEntry {
            source: CodexQuotaSource::LiveRpc,
            fallback_reason: None,
            codex_home: crate::journal::home_string(&fresh.service.home),
            ..row
        })
        .unwrap();
    assert_eq!(live.quota_identity.as_deref(), Some(fresh.a.as_str()));
    assert!(live.error.is_none());
}

#[test]
fn managed_desktop_native_quota_unconfirmed_tree_reports_recovery_with_existing_error() {
    use acct_protocol::{AccountScope, CodexQuotaEntry, CodexQuotaSource};
    let f = Fixture::new(StateBackend::Json);
    let path = f.service.home.join("auth.json");
    let before = fs::read(&path).unwrap();
    let result = f
        .service
        .query_native_with("Alpha", &f.service.home, |_| CodexQuotaEntry {
            alias: "Alpha".into(),
            scope: AccountScope::Desktop,
            codex_home: crate::journal::home_string(&f.service.home),
            quota_identity: None,
            email: None,
            plan: None,
            source: CodexQuotaSource::RolloutCache,
            snapshot_at: None,
            ordinary_usage_allowed: None,
            rate_limit_reset_credits: None,
            windows: Default::default(),
            fallback_reason: Some("synthetic native tree outcome unknown".into()),
            error: Some(CoreError::RecoveryRequired("synthetic tree failure".into()).error_info()),
        })
        .unwrap();
    assert_eq!(result.error.as_ref().unwrap().code, "RECOVERY_REQUIRED");
    assert!(result
        .error
        .as_ref()
        .unwrap()
        .message
        .contains("original shared Codex task"));
    assert!(result
        .fallback_reason
        .as_ref()
        .unwrap()
        .contains("synthetic native tree outcome unknown"));
    assert!(result.quota_identity.is_none());
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(matches!(
        f.service
            .query_native_with("Alpha", &f.service.home, |_| panic!(
                "uncertain provider result must not replay"
            )),
        Err(CoreError::RecoveryRequired(_))
    ));
}
