use std::fs;

use super::*;

// These fixtures model an empty shared login; never consult the OS principal's
// Credential Manager or a user's AGY environment while probing an isolated slot.
fn no_active_fixture(_: &Paths) -> Result<Option<Vec<u8>>, CoreError> {
    Ok(None)
}

fn fixture_jwt(email: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    format!(
        "header.{}.signature",
        URL_SAFE_NO_PAD.encode(serde_json::json!({"sub":format!("fixture-{email}")}).to_string())
    )
}

const SAMPLE: &str = r#"{
  "status":"SUCCESS",
  "command":{"name":"usage","data":{"groups":[
    {"name":"Gemini Models","buckets":[
      {"id":"gemini-weekly","window":"weekly","remaining_fraction":0.66786,"reset_time":"2026-12-15T12:26:25Z"},
      {"id":"gemini-5h","window":"5h","remaining_fraction":0.83734,"reset_time":"2026-12-10T09:45:59Z"}
    ]},
    {"name":"Claude and GPT models","buckets":[
      {"id":"3p-weekly","window":"weekly","remaining_fraction":1},
      {"id":"3p-5h","window":"5h","remaining_fraction":1}
    ]}
  ]}}
}"#;

#[test]
fn normalizes_usage_buckets_and_optional_reset() {
    let now = DateTime::parse_from_rfc3339("2026-12-10T09:45:00Z")
        .unwrap()
        .to_utc();
    let buckets = parse_usage(SAMPLE.as_bytes(), b"", true, now).unwrap();
    let gemini = buckets.gemini_5h.unwrap();
    assert_eq!(gemini.remaining_pct, 83.73);
    assert_eq!(gemini.reset_in_secs, Some(59));
    assert_eq!(buckets.gemini_weekly.unwrap().remaining_pct, 66.79);
    let weekly = buckets.third_party_weekly.unwrap();
    assert_eq!(weekly.remaining_pct, 100.0);
    assert!(weekly.reset_at.is_none() && weekly.reset_in_secs.is_none());
    assert!(buckets.third_party_5h.unwrap().reset_at.is_none());
    let sample = SAMPLE.replace("0.83734", "-1.5").replace("0.66786", "1.9");
    let buckets = parse_usage(
        sample.as_bytes(),
        b"",
        true,
        now + chrono::Duration::hours(1),
    )
    .unwrap();
    let gemini = buckets.gemini_5h.unwrap();
    assert_eq!(gemini.remaining_pct, 0.0);
    assert_eq!(gemini.reset_in_secs, Some(0));
    assert_eq!(buckets.gemini_weekly.unwrap().remaining_pct, 100.0);
}

#[test]
fn normalizes_legacy_weekly_ids_with_independent_pool_resets() {
    let usage = SAMPLE.replace("\"id\":\"gemini-weekly\"", "\"bucket_id\":\"gemini_weekly\"")
        .replace(
            r#""id":"3p-weekly","window":"weekly","remaining_fraction":1"#,
            r#""id":"third_party_weekly","remaining_fraction":1,"reset_time":"2026-12-16T03:00:00+08:00""#,
        );
    let now = DateTime::parse_from_rfc3339("2026-12-10T09:45:00Z")
        .unwrap()
        .to_utc();
    let buckets = parse_usage(usage.as_bytes(), b"", true, now).unwrap();
    assert_eq!(
        buckets.gemini_weekly.unwrap().reset_at.as_deref(),
        Some("2026-12-15T12:26:25Z")
    );
    assert_eq!(
        buckets.third_party_weekly.unwrap().reset_at.as_deref(),
        Some("2026-12-15T19:00:00Z")
    );
}

#[test]
fn rejects_malformed_versions_and_usage_errors() {
    for (version, supported) in [
        ("1.5.26", false),
        ("1.5.27", cfg!(unix)),
        ("1.5.99", cfg!(unix)),
        ("1.6.0", true),
        ("1.10.0", true),
        ("2.0.0", true),
    ] {
        assert_eq!(
            parse_version(version).unwrap() >= MINIMUM_VERSION,
            supported
        );
    }
    for version in ["agy 1.5.27", "1.5", "1.+5.27", "1.5.027", "1.5.27.1"] {
        assert_eq!(parse_version(version), None);
    }
    assert!(parse_usage(b"not JSON", b"", true, Utc::now()).is_err());
    assert!(parse_usage(
        br#"{"status":"SUCCESS","command":{"data":{"groups":[]}}}"#,
        b"",
        true,
        Utc::now()
    )
    .is_err());
    let error = parse_usage(
        br#"{"status":"ERROR","message":"invalid_grant secret-material"}"#,
        b"",
        false,
        Utc::now(),
    )
    .unwrap_err();
    assert!(matches!(error, CoreError::CredentialInvalid(_)));
    assert!(!error.to_string().contains("secret-material"));
    for (stdout, success) in [(SAMPLE.as_bytes(), false), (b"not JSON", true)] {
        assert!(matches!(
            parse_usage(stdout, b"invalid_grant", success, Utc::now()),
            Err(CoreError::CredentialInvalid(_))
        ));
    }
}

#[test]
fn usage_recognizes_account_challenges_and_only_includes_safe_urls() {
    let raw = br#"{"status":"ERROR","message":"invalid_grant; appeal https:\/\/support.google.com:443\/accounts?hl=en"}"#;
    let error = parse_usage(raw, b"", false, Utc::now()).unwrap_err();
    assert_eq!(
        account_action_details(&error).unwrap()["action_url"],
        "https://support.google.com/accounts?hl=en"
    );
    let raw = br#"{"status":"ERROR","message":"invalid_grant","action_required":false}"#;
    assert!(matches!(
        parse_usage(raw, b"", false, Utc::now()),
        Err(CoreError::CredentialInvalid(_))
    ));
    for url in [
        "http://accounts.google.com/appeal",
        "https://accounts.google.com.evil.test/appeal",
        "https://accounts.google.com:444/appeal",
        "https://accounts.google.com@support.google.com/appeal",
        "https://user:pass@accounts.google.com/appeal",
        "https://@accounts.google.com/appeal",
    ] {
        let stderr = format!("invalid_grant. Visit {url}");
        let error = parse_usage(b"", stderr.as_bytes(), false, Utc::now()).unwrap_err();
        assert!(matches!(error, CoreError::CredentialInvalid(_)), "{url}");
    }
    for url in [
        "https://accounts.google.com/appeal?%43ODE=secret",
        "https://accounts.google.com/appeal?hl=en;token=secret",
        "https://accounts.google.com/appeal#/form?refresh_token=secret",
        "https://accounts.google.com/appeal?%2572apt=secret&continue=https://support.google.com/",
    ] {
        let stderr = format!("invalid_grant. Visit {url}");
        let error = parse_usage(b"", stderr.as_bytes(), false, Utc::now()).unwrap_err();
        assert_eq!(
            account_action_details(&error),
            Some(&serde_json::json!({"reason": "action_required"})),
            "{url}"
        );
    }
}

#[test]
fn queries_fake_agy_and_enforces_minimum_version() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("usage.json"), SAMPLE).unwrap();
    let write_binary = |version| {
        #[cfg(windows)]
        let (name, script) = ("agy.cmd", format!(
            "@echo off\r\nif \"%~1\"==\"--version\" (echo {version}& exit /b 0)\r\nset \"arg=%~1\"\r\nif \"%arg:~0,13%\"==\"--gemini_dir=\" shift\r\nif not \"%~1 %~2\"==\"usage --json\" exit /b 8\r\ntype \"%~dp0usage.json\"\r\n"
        ));
        #[cfg(unix)]
        let (name, script) = ("agy", format!(
            "#!/bin/sh\nif [ \"$1\" = '--version' ]; then printf '%s\\n' {version}; exit; fi\ncase \"$1\" in --gemini_dir=*) [ \"${{1#--gemini_dir=}}\" = \"$(dirname \"$0\")\" ] || exit 7; shift;; esac\n[ \"$1 $2\" = 'usage --json' ] || exit 8\ncat \"$(dirname \"$0\")/usage.json\"\n"
        ));
        let path = dir.path().join(name);
        fs::write(&path, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        path
    };
    let path = write_binary("1.6.0");
    assert_eq!(version(&path, 5).unwrap(), "1.6.0");
    let active = query(Some(&path), 5, None);
    assert!(active.active && active.snapshot_at.is_none());
    assert_eq!(
        active.error.unwrap().details.unwrap()["reason"],
        "shared_login_quota_unsafe"
    );
    let path = write_binary("1.5.26");
    let error = version(&path, 5).unwrap_err();
    assert!(error.to_string().contains(MINIMUM_VERSION_LABEL), "{error}");
}

#[test]
fn detects_stderr_only_invalid_grant_from_fake_agy() {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(windows)]
    let (name, script) = (
        "agy.cmd",
        "@echo off\r\n>&2 echo invalid_grant secret-material\r\nexit /b 1\r\n",
    );
    #[cfg(unix)]
    let (name, script) = (
        "agy",
        "#!/bin/sh\nprintf '%s\\n' 'invalid_grant secret-material' >&2\nexit 1\n",
    );
    let path = dir.path().join(name);
    fs::write(&path, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut row = entry("isolated", false);
    row.agy_version = Some(if cfg!(unix) { "1.5.27" } else { "1.6.0" }.into());
    let error = usage(&path, 5, &mut row, dir.path()).unwrap_err();
    assert!(matches!(error, CoreError::CredentialInvalid(_)), "{error}");
    assert_eq!(
        error.exit_code(),
        acct_protocol::ExitCode::CredentialInvalid
    );
    assert!(!error.to_string().contains("secret-material"));
}

#[test]
fn kills_fake_agy_if_usage_stops_responding() {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(windows)]
    let (name, script) = ("agy.cmd", "@echo off\r\nif \"%~1\"==\"--version\" (echo 1.6.0& exit /b 0)\r\n:waiting\r\ngoto waiting\r\n");
    #[cfg(unix)]
    let (name, script) = (
        "agy",
        "#!/bin/sh\nif [ \"$1\" = '--version' ]; then echo 1.5.27; exit; fi\nexec sleep 30\n",
    );
    let path = dir.path().join(name);
    fs::write(&path, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let entry = query(Some(&path), 1, Some(("isolated", dir.path())));
    assert_eq!(
        entry.agy_version.as_deref(),
        Some(if cfg!(unix) { "1.5.27" } else { "1.6.0" })
    );
    assert_eq!(entry.error.unwrap().message, "AGY usage timed out");
}

const MOCK: &str = r####"
use std::{env, fs, path::PathBuf, process};

fn maybe_launch_helper(base: &std::path::Path) {
    if base.join("launch-failing-helper").exists() {
        // The wrapper returns valid quota and exits zero before the owned helper fails.
        process::Command::new(env::current_exe().unwrap()).arg("failed-helper")
            .stdin(process::Stdio::null()).stdout(process::Stdio::null())
            .stderr(process::Stdio::null()).spawn().unwrap();
    }
}

fn main() {
    let base = env::current_exe().unwrap().parent().unwrap().to_path_buf();
    let args: Vec<String> = env::args().skip(1).collect();
    let first = args.first().map(String::as_str).unwrap_or_default();
    if first == "failed-helper" {
        std::thread::sleep(std::time::Duration::from_millis(220));
        fs::write(base.join("helper-failed"), b"1").unwrap();
        process::exit(17);
    }
    if args.get(1).is_some_and(|arg| arg == "models") {
        maybe_launch_helper(&base);
        return;
    }
    if first == "--version" {
        if base.join("serial-check").exists() {
            use std::io::Write;
            fs::OpenOptions::new().append(true).create(true).open(base.join("version-calls"))
                .unwrap().write_all(b"1").unwrap();
        }
        print!("{}", if base.join("unified-fixture").exists() { "1.6.4" } else if cfg!(unix) { "1.5.27" } else { "1.6.0" });
        return;
    }
    if args.get(1).is_some_and(|arg|arg=="login") {
        fs::write(base.join("native-status-called"), b"1").unwrap();
        let root=PathBuf::from(first.strip_prefix("--gemini_dir=").unwrap());
        assert!(root.ends_with("home/.gemini"));
        assert_eq!(args[2..], ["--status".to_string()]);
        if let Ok(text) = fs::read_to_string(base.join("login-stderr")) { eprint!("{text}"); }
        match fs::read_to_string(base.join("login-status")) {
            Ok(text) => print!("{text}"),
            Err(_) => process::exit(1),
        }
        return;
    }
    if first == "usage" {
        fs::write(base.join("active-usage"), b"1").unwrap();
        assert_eq!(args[1..], ["--json".to_string()]);
        print!("{}", fs::read_to_string(base.join("usage.json")).unwrap());
        return;
    }
    let Some(dir) = first.strip_prefix("--gemini_dir=") else { process::exit(8) };
    let dir = PathBuf::from(dir);
    // Count isolated queries so tests can prove a slot is never queried twice.
    use std::io::Write;
    fs::OpenOptions::new().append(true).create(true).open(base.join("usage-calls"))
        .unwrap().write_all(b"1").unwrap();
    assert_eq!(args[1..], ["usage".to_string(), "--json".to_string()]);
    let token = dir.join(if cfg!(windows) || base.join("unified-fixture").exists() {
        "antigravity-cli/antigravity-oauth-token-unified"
    } else {
        "antigravity-cli/antigravity-oauth-token"
    });
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(env::var("HOME").unwrap(), dir.display().to_string());
        assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&token).unwrap().permissions().mode() & 0o777, 0o600);
    }
    #[cfg(windows)]
    assert_eq!(env::var("AGY_CLI_FORCE_FILE_TOKEN_STORAGE").unwrap(), "1");
    fs::write(base.join("query-dir"), dir.display().to_string()).unwrap();
    let raw = fs::read_to_string(&token).unwrap();
    let serial = base.join("serial-check").exists();
    let running = base.join("usage-running");
    if serial {
        // create_new proves two synthetic usage processes never overlap.
        fs::OpenOptions::new().write(true).create_new(true).open(&running).unwrap();
        fs::OpenOptions::new().append(true).create(true).open(base.join("usage-order"))
            .unwrap().write_all(if raw.contains("original-other") { b"O" } else { b"W" }).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(150));
    }
    if let Ok(message) = fs::read_to_string(base.join("reject")) {
        eprintln!("{message}");
        process::exit(4);
    }
    assert!(raw.contains("original"));
    if base.join("remove-credential").exists() {
        fs::remove_file(&token).unwrap();
    } else if !base.join("keep-credential").exists() {
        fs::write(
            &token,
            raw.replace("original", "rotated").replace("old-access", "new-access"),
        )
        .unwrap();
    }
    if base.join("alternate-layout").exists() {
        // Actual native writeback migrated the private profile, not just
        // added an extra credential next to the staged one.
        let other = dir.join("antigravity-cli/antigravity-oauth-token");
        let mut written = fs::read_to_string(&token).unwrap();
        if base.join("alternate-wrong-owner").exists() {
            written = written.replace("other@example.test", "unrelated@example.test");
        }
        if base.join("alternate-wrong-route").exists() {
            written = written.replace("consumer", "gcp");
        }
        fs::remove_file(&token).unwrap();
        fs::write(other, written).unwrap();
        if base.join("alternate-unknown").exists() { process::exit(17); }
    }
    if base.join("second-conflict").exists() {
        let second = dir.join(if cfg!(windows) {"jetski-standalone-oauth-token-unified"} else {"jetski-standalone-oauth-token"});
        fs::write(second, &raw).unwrap();
    }
    if base.join("sparse-cli-other-email").exists() || base.join("sparse-cli-other-route").exists() {
        let second = dir.join(if cfg!(windows) {"jetski-standalone-oauth-token-unified"} else {"jetski-standalone-oauth-token"});
        fs::write(&token, r#"{"token":{"refresh_token":"rotated-other","access_token":"new-access"}}"#).unwrap();
        let alternate = if base.join("sparse-cli-other-email").exists() {
            r#"{"id_token_email":"unrelated@example.test","token":{"refresh_token":"rotated-other","access_token":"new-access"}}"#
        } else {
            r#"{"id_token_email":"other@example.test","auth_method":"gcp","project_id":"unrelated-project","token":{"refresh_token":"rotated-other","access_token":"new-access"}}"#
        };
        fs::write(second, alternate).unwrap();
    }
    if base.join("change-identity").exists() {
        let written = fs::read_to_string(&token).unwrap();
        fs::write(&token, written.replace("other@example.test", "unrelated@example.test")).unwrap();
    }
    if base.join("damage-rotation").exists() && raw.contains("original-backup") {
        fs::write(&token, b"{").unwrap();
    }
    if serial { fs::remove_file(&running).unwrap(); }
    maybe_launch_helper(&base);
    print!("{}", fs::read_to_string(base.join("usage.json")).unwrap());
}
"####;

fn mock_agy(dir: &Path) -> PathBuf {
    let path = dir.join(format!("agy{}", std::env::consts::EXE_SUFFIX));
    let source = dir.join("mock-agy.rs");
    fs::write(&source, MOCK).unwrap();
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

#[test]
fn queries_saved_accounts_in_private_dirs_and_persists_the_queried_slot() {
    use std::path::PathBuf;

    use serde_json::json;

    use crate::{
        agy::slots::{import, parse_cli_token, write_isolated_token, CredentialHealth},
        vault::{create_private_dir, encode_json},
    };

    let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = Paths::from_dirs(
        temp.path().join("home"),
        temp.path().join("data"),
        None,
        None,
    );
    let store = AgyStore::new(&paths);
    let import_slot = |alias, email, refresh| {
        let file = temp.path().join(format!("{refresh}.json"));
        fs::write(
            &file,
            encode_json(&json!({
                "id_token_email": email,
                "id_token": fixture_jwt(email),
                "auth_method": "consumer",
                "token": { "refresh_token": refresh, "access_token": "old-access" }
            }))
            .unwrap(),
        )
        .unwrap();
        import(&paths, &file, Some(alias)).unwrap();
    };
    import_slot("saved", "saved@example.test", "original");
    import_slot("saved", "saved@example.test", "backup");
    import_slot("current", "live@example.test", "live");
    import_slot("filtered", "filtered@example.test", "never-queried");
    let mut vault = store.load().unwrap();
    let primary = vault.credentials[0].credential_id.clone();
    let sibling = vault.credentials[1].credential_id.clone();
    vault.credentials[0].health = CredentialHealth::Valid;
    store.save(&vault).unwrap();

    fs::write(temp.path().join("usage.json"), SAMPLE).unwrap();
    let binary = mock_agy(temp.path());

    let live = fs::read(temp.path().join("live.json")).unwrap();
    let _lock = store.lock_clear().unwrap();
    let entries = query_all_with(&store, &binary, Some(&live), &["saved".into()], 5).unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|entry| (entry.alias.as_str(), entry.active))
            .collect::<Vec<_>>(),
        [("current", true), ("saved", false)]
    );
    assert_eq!(
        entries[0].error.as_ref().unwrap().details.as_ref().unwrap()["reason"],
        "shared_login_quota_unsafe"
    );
    assert!(entries[1].error.is_none(), "{entries:?}");
    let isolated_dir = PathBuf::from(fs::read_to_string(temp.path().join("query-dir")).unwrap());
    assert!(!isolated_dir.exists());

    // An explicit slot query uses the same isolated home on every platform.
    let slot_dir = temp.path().join("explicit");
    create_private_dir(&slot_dir).unwrap();
    write_isolated_token(
        &slot_dir,
        &parse_cli_token(
            &encode_json(&json!({
                "id_token_email": "other@example.test",
                "token": { "refresh_token": "original", "access_token": "old-access" }
            }))
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let slot = query(Some(&binary), 5, Some(("other", &slot_dir)));
    assert!(slot.error.is_none(), "{:?}", slot.error);
    assert_eq!(slot.alias, "other");
    assert!(!slot.active);
    assert_eq!(
        slot.agy_version.as_deref(),
        Some(if cfg!(unix) { "1.5.27" } else { "1.6.0" })
    );
    let mut vault = store.load().unwrap();
    let token = &vault.slot(&primary).unwrap().token_payload.token;
    assert_eq!(token.refresh_token, "rotated");
    assert_eq!(token.access_token, "new-access");

    // Newer slot selection still targets the same credential on a later invalid grant.
    vault.credentials[1].health = CredentialHealth::Valid;
    vault.credentials[1].updated_at = 0;
    store.save(&vault).unwrap();
    fs::write(temp.path().join("reject"), "invalid_grant").unwrap();
    let entries = query_all_with(&store, &binary, Some(&live), &["saved".into()], 5).unwrap();
    assert_eq!(
        entries[1].error.as_ref().unwrap().code,
        acct_protocol::error_codes::CREDENTIAL_INVALID
    );
    let vault = store.load().unwrap();
    assert_eq!(
        vault.slot(&primary).unwrap().health,
        CredentialHealth::Revoked
    );
    let backup = vault.slot(&sibling).unwrap();
    assert_eq!(backup.health, CredentialHealth::Valid);
    assert_eq!(backup.token_payload.token.refresh_token, "backup");
}

#[test]
fn isolated_usage_challenges_keep_an_imported_slot_until_a_plain_grant_error() {
    use crate::agy::slots::{import, AccountStatus, CredentialHealth};
    use serde_json::json;
    for (message, challenge) in [
        (
            "invalid_grant. Visit https://accounts.google.com/appeal?rapt=fixture-secret",
            true,
        ),
        ("invalid_grant. Account verification required.", true),
        ("invalid_grant", false),
    ] {
        let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let paths = Paths::from_dirs(
            temp.path().join("home"),
            temp.path().join("data"),
            None,
            None,
        );
        let source = temp.path().join("import-token.json");
        fs::write(
            &source,
            json!({"id_token_email":"saved@example.test","token":{"refresh_token":"original"}})
                .to_string(),
        )
        .unwrap();
        import(&paths, &source, Some("saved")).unwrap();
        let store = AgyStore::new(&paths);
        let _lock = store.lock_clear().unwrap();
        let mut vault = store.load().unwrap();
        let id = vault.credentials[0].credential_id.clone();
        let original = vault.credentials[0].token_payload.clone();
        assert_eq!(vault.credentials[0].health, CredentialHealth::Unverified);
        fs::write(temp.path().join("usage.json"), SAMPLE).unwrap();
        let binary = mock_agy(temp.path());
        fs::write(temp.path().join("reject"), message).unwrap();
        vault.accounts[0].status = AccountStatus::Ok;
        store.save(&vault).unwrap();
        let mut entries = query_all_with(&store, &binary, None, &[], 5).unwrap();
        let error = entries.remove(1).error.unwrap();
        vault = store.load().unwrap();
        if challenge {
            assert_eq!(error.code, acct_protocol::error_codes::PREFLIGHT_BLOCKED);
            assert_eq!(error.details, Some(json!({"reason":"action_required"})));
            assert!(!error.message.contains("fixture-secret"));
            assert_eq!(vault.accounts[0].status, AccountStatus::ValidationRequired);
            assert_eq!(
                vault.slot(&id).unwrap().health,
                CredentialHealth::Unverified
            );
        } else {
            assert_eq!(error.code, acct_protocol::error_codes::CREDENTIAL_INVALID);
            assert_eq!(vault.slot(&id).unwrap().health, CredentialHealth::Revoked);
            assert_eq!(vault.accounts[0].status, AccountStatus::Revoked);
        }
        assert!(store.acquire_grant(&original).is_err());
    }
}

fn import_token(
    temp: &Path,
    auth_method: &str,
    refresh: &str,
) -> crate::agy::slots::AgyOAuthTokenFile {
    use serde_json::json;

    use crate::agy::slots::{import, parse_cli_token};

    let paths = Paths::from_dirs(temp.join("home"), temp.join("data"), None, None);
    let file = temp.join(format!("{auth_method}-token.json"));
    let raw = crate::vault::encode_json(&json!({
        "auth_method": auth_method,
        "id_token_email": "work@example.test",
        "id_token": fixture_jwt("work@example.test"),
        "project_id": (auth_method != "consumer").then_some("gcp-project-1"),
        "location": (auth_method != "consumer").then_some("us-central1"),
        "user_tier": "standard",
        "token": {"refresh_token": refresh, "access_token": "old-access"}
    }))
    .unwrap();
    fs::write(&file, &raw).unwrap();
    import(&paths, &file, Some("work")).unwrap();
    parse_cli_token(&raw).unwrap()
}

#[test]
fn business_slots_are_project_metadata_without_native_usage() {
    for method in ["gcp", "business"] {
        let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let paths = Paths::from_dirs(
            temp.path().join("home"),
            temp.path().join("data"),
            None,
            None,
        );
        let store = AgyStore::new(&paths);
        import_token(temp.path(), method, "original");
        let binary = mock_agy(temp.path());
        let _lock = store.lock_clear().unwrap();
        let before = store.load().unwrap();
        let rows = query_all_with(&store, &binary, None, &[], 5).unwrap();
        let row = rows.iter().find(|row| row.alias == "work").unwrap();
        assert_eq!(row.source, AgyQuotaSource::ProjectBilling);
        assert!(row.error.is_none() && row.snapshot_at.is_none());
        assert_eq!(row.buckets, AgyQuotaBuckets::default());
        let mut vault = store.load().unwrap();
        let target = QuotaTarget::preferred(&vault, &vault.accounts[0]);
        let rows = query_isolated_targets(
            &store,
            &mut vault,
            &[target],
            &SharedQuota::new(&before, None).unwrap(),
            &binary,
            &Err(CoreError::blocked("missing native version")),
            5,
        );
        assert_eq!(rows[0].source, AgyQuotaSource::ProjectBilling);
        assert!(!temp.path().join("usage-calls").exists());
        assert_eq!(store.load().unwrap().credentials, before.credentials);
    }
}

#[test]
fn consumer_slots_still_report_a_missing_quota_summary_as_an_error() {
    let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = Paths::from_dirs(
        temp.path().join("home"),
        temp.path().join("data"),
        None,
        None,
    );
    let store = AgyStore::new(&paths);
    import_token(temp.path(), "consumer", "original");
    fs::write(
        temp.path().join("usage.json"),
        r#"{"status":"SUCCESS","message":"no quota summary is available for this account","command":{"data":{"groups":[]}}}"#,
    )
    .unwrap();
    let binary = mock_agy(temp.path());
    let _lock = store.lock_clear().unwrap();
    let entries = query_all_with(&store, &binary, None, &[], 5).unwrap();
    let entry = entries.iter().find(|entry| entry.alias == "work").unwrap();
    assert!(entry.error.is_some());
    assert!(entry.billing_note.is_none());
    assert_eq!(entry.auth_method.as_deref(), Some("consumer"));
}

#[test]
fn the_active_entry_reads_business_metadata_from_the_live_token() {
    let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = Paths::from_dirs(
        temp.path().join("home"),
        temp.path().join("data"),
        None,
        None,
    );
    let store = AgyStore::new(&paths);
    let business = import_token(temp.path(), "business", "original");
    fs::write(temp.path().join("usage.json"), SAMPLE).unwrap();
    let binary = mock_agy(temp.path());
    let live = crate::vault::encode_json(&business).unwrap();
    let _lock = store.lock_clear().unwrap();
    let entries = query_all_with(&store, &binary, Some(&live), &[], 5).unwrap();
    let active = &entries[0];
    assert!(active.active);
    assert_eq!(active.auth_method.as_deref(), Some("business"));
    assert_eq!(active.project_id.as_deref(), Some("gcp-project-1"));
    assert_eq!(active.location.as_deref(), Some("us-central1"));
    assert_eq!(active.user_tier.as_deref(), Some("standard"));
    assert!(active.error.is_none(), "{:?}", active.error);
    assert_eq!(active.source, AgyQuotaSource::ProjectBilling);
    assert_eq!(active.buckets, AgyQuotaBuckets::default());
    assert!(active.billing_note.is_some());
}

#[test]
fn a_success_status_never_hides_consumer_credential_challenges() {
    use crate::agy::slots::CredentialHealth;

    for (response, code, health) in [
        (
            r#"{"status":"SUCCESS","message":"Account verification required","command":{"data":{"groups":[]}}}"#,
            acct_protocol::error_codes::PREFLIGHT_BLOCKED,
            CredentialHealth::Unverified,
        ),
        (
            r#"{"status":"SUCCESS","message":"invalid_grant","command":{"data":{"groups":[]}}}"#,
            acct_protocol::error_codes::CREDENTIAL_INVALID,
            CredentialHealth::Revoked,
        ),
        (
            r#"{"status":"SUCCESS","message":"invalid_grant","command":{"data":{}}}"#,
            acct_protocol::error_codes::CREDENTIAL_INVALID,
            CredentialHealth::Revoked,
        ),
    ] {
        let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let paths = Paths::from_dirs(
            temp.path().join("home"),
            temp.path().join("data"),
            None,
            None,
        );
        let store = AgyStore::new(&paths);
        import_token(temp.path(), "consumer", "original");
        let id = store.load().unwrap().credentials[0].credential_id.clone();
        fs::write(temp.path().join("usage.json"), response).unwrap();
        let binary = mock_agy(temp.path());

        let _lock = store.lock_clear().unwrap();
        let entries = query_all_with(&store, &binary, None, &[], 5).unwrap();
        let entry = entries.iter().find(|entry| entry.alias == "work").unwrap();
        let error = entry.error.as_ref().unwrap();
        assert_eq!(error.code, code, "{response}");
        assert!(entry.billing_note.is_none(), "{response}");
        assert_eq!(
            store.load().unwrap().slot(&id).unwrap().health,
            health,
            "{response}"
        );
    }
}

#[test]
fn offline_entries_report_unknown_availability_from_the_vault_alone() {
    use crate::agy::slots::{import, CredentialHealth};

    let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = Paths::from_dirs(
        temp.path().join("home"),
        temp.path().join("data"),
        None,
        None,
    );
    let store = AgyStore::new(&paths);
    for (alias, email, refresh) in [
        ("work", "work@example.test", "one"),
        ("other", "other@example.test", "two"),
    ] {
        let file = temp.path().join(format!("{refresh}.json"));
        fs::write(
            &file,
            crate::vault::encode_json(&serde_json::json!({
                "auth_method": "business",
                "id_token_email": email,
                "project_id": "gcp-project-1",
                "location": "us-central1",
                "token": {"refresh_token": refresh},
            }))
            .unwrap(),
        )
        .unwrap();
        import(&paths, &file, Some(alias)).unwrap();
    }

    // No AGY binary is reachable: offline mode must never look for one.
    let entries = offline_entries_with(&paths, no_active_fixture).unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|entry| (entry.alias.as_str(), entry.active))
            .collect::<Vec<_>>(),
        [("active", true), ("work", false), ("other", false)]
    );
    for entry in &entries {
        let error = entry.error.as_ref().unwrap();
        assert_eq!(error.code, "OFFLINE", "{entry:?}");
        assert_eq!(
            error.message,
            "Offline mode: AGY quota snapshot unavailable"
        );
        assert_eq!(entry.buckets, AgyQuotaBuckets::default());
        assert!(entry.snapshot_at.is_none() && entry.agy_version.is_none());
    }
    assert_eq!(entries[1].auth_method.as_deref(), Some("business"));
    assert_eq!(entries[1].project_id.as_deref(), Some("gcp-project-1"));
    assert_eq!(entries[1].location.as_deref(), Some("us-central1"));

    // Vault state replaces the offline placeholder.
    let mut vault = store.load().unwrap();
    let work = vault.credentials[0].credential_id.clone();
    vault.revoke_slot(&work).unwrap();
    store.save(&vault).unwrap();
    let entries = offline_entries_with(&paths, no_active_fixture).unwrap();
    let work = entries.iter().find(|entry| entry.alias == "work").unwrap();
    assert_eq!(
        work.error.as_ref().unwrap().code,
        acct_protocol::error_codes::CREDENTIAL_INVALID
    );

    let mut vault = store.load().unwrap();
    vault
        .accounts
        .iter_mut()
        .find(|account| account.alias == "other")
        .unwrap()
        .disabled = true;
    store.save(&vault).unwrap();
    let entries = offline_entries_with(&paths, no_active_fixture).unwrap();
    let other = entries.iter().find(|entry| entry.alias == "other").unwrap();
    assert_eq!(
        other.error.as_ref().unwrap().code,
        acct_protocol::error_codes::PREFLIGHT_BLOCKED
    );
    assert_eq!(
        store.load().unwrap().credentials[1].health,
        CredentialHealth::Unverified
    );
}

#[test]
fn offline_entries_never_create_local_state() {
    use crate::agy::slots::import;

    let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = Paths::from_dirs(
        temp.path().join("home"),
        temp.path().join("data"),
        None,
        None,
    );
    let entries = offline_entries_with(&paths, no_active_fixture).unwrap();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].active);
    assert_eq!(entries[0].error.as_ref().unwrap().code, "OFFLINE");
    // A fresh install has no vault, so `--offline` must not create the data directory.
    assert!(!paths.data_dir.exists());

    // An existing vault is read without recreating the operation lock.
    let file = temp.path().join("token.json");
    fs::write(
        &file,
        crate::vault::encode_json(&serde_json::json!({
            "id_token_email": "work@example.test",
            "token": {"refresh_token": "work"},
        }))
        .unwrap(),
    )
    .unwrap();
    import(&paths, &file, Some("work")).unwrap();
    let lock = paths.data_dir.join("operation.lock");
    fs::remove_file(&lock).unwrap();
    let entries = offline_entries_with(&paths, no_active_fixture).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].alias, "work");
    assert!(!lock.exists());
}

#[test]
fn success_with_usable_buckets_still_reports_rejected_credentials() {
    let now = Utc::now();
    // `SAMPLE` carries four usable buckets; an explicit challenge must still win.
    let challenge = SAMPLE.replacen(
        "\"status\":\"SUCCESS\",",
        "\"status\":\"SUCCESS\",\"message\":\"Account verification required\",",
        1,
    );
    let error = parse_usage(challenge.as_bytes(), b"", true, now).unwrap_err();
    assert!(account_action_details(&error).is_some(), "{error}");

    let grant = SAMPLE.replacen(
        "\"status\":\"SUCCESS\",",
        "\"status\":\"SUCCESS\",\"message\":\"invalid_grant\",",
        1,
    );
    let error = parse_usage(grant.as_bytes(), b"", true, now).unwrap_err();
    assert!(matches!(error, CoreError::CredentialInvalid(_)), "{error}");

    // A grant rejection that only appears on stderr is equally decisive.
    let error = parse_usage(SAMPLE.as_bytes(), b"invalid_grant", true, now).unwrap_err();
    assert!(matches!(error, CoreError::CredentialInvalid(_)), "{error}");
}

struct JobFixture {
    _temp: tempfile::TempDir,
    paths: Paths,
    binding: JobBinding,
    primary: String,
    sibling: String,
    work_sub: String,
}

fn job_fixture() -> JobFixture {
    job_fixture_with_sibling_refresh("backup")
}

/// The mock binary only rotates tokens it recognizes, so a test that must query the
/// second slot gives it a refresh token the mock accepts.
fn job_fixture_with_sibling_refresh(sibling_refresh: &str) -> JobFixture {
    use crate::agy::slots::{import, managed_home_name, CredentialHealth};

    let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = Paths::from_dirs(
        temp.path().join("home"),
        temp.path().join("data"),
        None,
        None,
    );
    let store = AgyStore::new(&paths);
    for (alias, email, refresh) in [
        ("work", "work@example.test", "original"),
        ("work", "work@example.test", sibling_refresh),
        ("other", "other@example.test", "original-other"),
    ] {
        let file = temp.path().join(format!("{alias}-{refresh}.json"));
        fs::write(
            &file,
            crate::vault::encode_json(&serde_json::json!({
                "id_token_email": email,
                "id_token": fixture_jwt(email),
                "auth_method": "consumer",
                "token": {"refresh_token": refresh, "access_token": "old-access"},
            }))
            .unwrap(),
        )
        .unwrap();
        import(&paths, &file, Some(alias)).unwrap();
    }
    let mut vault = store.load().unwrap();
    let primary = vault.credentials[0].credential_id.clone();
    let sibling = vault.credentials[1].credential_id.clone();
    // The sibling is the preferred slot; the job is still bound to the primary credential.
    vault.credentials[0].health = CredentialHealth::Valid;
    vault.credentials[0].updated_at = 0;
    vault.credentials[1].health = CredentialHealth::Valid;
    let work_sub = vault.accounts[0].sub.clone();
    store.save(&vault).unwrap();
    fs::write(temp.path().join("usage.json"), SAMPLE).unwrap();
    let binding = JobBinding {
        job_id: "job".into(),
        codex_owner: None,
        provider: acct_protocol::AccountProvider::Agy,
        alias: "work".into(),
        home_dir: crate::journal::home_string(
            &paths.agy_homes_dir().join(managed_home_name(&primary)),
        ),
        sub: Some(work_sub.clone()),
        credential_id: Some(primary.clone()),
        created_at: "2026-12-11T00:00:00Z".into(),
        resume_command: None,
        restart_hint: None,
    };
    JobFixture {
        _temp: temp,
        paths,
        binding,
        primary,
        sibling,
        work_sub,
    }
}

#[test]
fn pending_unverified_refresh_blocks_native_quota_before_staging() {
    let f = job_fixture();
    let store = AgyStore::new(&f.paths);
    let mut vault = store.load().unwrap();
    let source = vault.slot(&f.primary).unwrap().clone();
    let mut pending = source.token_payload.clone();
    pending.token.refresh_token = "synthetic-unverified-refresh".into();
    vault
        .pending_refresh
        .insert(source.refresh_hash.clone(), pending);
    store.save(&vault).unwrap();
    let mut row = entry("work", false);
    let result = run_isolated_usage(
        &store,
        &vault,
        Path::new("unusable-fake-binary"),
        1,
        &f.primary,
        &mut row,
    );
    assert!(
        matches!(result, Err(CoreError::PreflightBlocked { message, .. }) if message.contains("pending unverified refresh"))
    );
    assert_eq!(store.load().unwrap().slot(&f.primary).unwrap(), &source);
    assert!(!f.paths.data_dir.join("quota").exists());
}

#[test]
fn job_queries_read_the_exact_bound_credential_and_list_alternatives() {
    let f = job_fixture();
    let store = AgyStore::new(&f.paths);
    let binary = mock_agy(f._temp.path());
    let entries = query_for_job_with(
        &f.paths,
        &f.binding,
        false,
        5,
        Some(&binary),
        no_active_fixture,
    )
    .unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|entry| (entry.alias.as_str(), entry.error.is_some()))
            .collect::<Vec<_>>(),
        [("work", false), ("other", false)]
    );
    assert_eq!(
        entries[0].agy_version.as_deref(),
        Some(if cfg!(unix) { "1.5.27" } else { "1.6.0" })
    );
    assert!(entries[0].buckets.gemini_weekly.is_some());
    // The bound slot rotated; the preferred sibling was never queried.
    let vault = store.load().unwrap();
    let primary = vault.slot(&f.primary).unwrap();
    assert_eq!(primary.token_payload.token.refresh_token, "rotated");
    assert_eq!(primary.token_payload.token.access_token, "new-access");
    let sibling = vault.slot(&f.sibling).unwrap();
    assert_eq!(sibling.token_payload.token.refresh_token, "backup");
    assert_eq!(sibling.token_payload.token.access_token, "old-access");
    assert!(!entries[0].active);
}

#[cfg(unix)]
#[test]
fn unified_quota_stages_exact_layout_and_rejects_mixed_rotation() {
    use crate::agy::slots::UnixLayout;
    for mixed in [false, true] {
        let f = job_fixture();
        let store = AgyStore::new(&f.paths);
        let base = f._temp.path();
        fs::write(base.join("unified-fixture"), b"1").unwrap();
        let live = fs::read(base.join("work-original.json")).unwrap();
        let shared = f.paths.gemini_dir().join(UnixLayout::Unified.cli());
        crate::vault::atomic_write(&shared, &live).unwrap();
        let marker = shared.with_file_name("antigravity-oauth-token-unified-session");
        fs::write(&marker, b"").unwrap();
        let binary = mock_agy(base);
        if mixed {
            fs::write(base.join("second-conflict"), b"1").unwrap();
        }
        let _lock = store.lock_clear().unwrap();
        let before = store.load().unwrap();
        let rows =
            query_direct_with(&store, Some(&live), &["other".into()], 5, Some(&binary)).unwrap();
        assert_eq!(rows[0].agy_version.as_deref(), Some("1.6.4"));
        let queried = PathBuf::from(fs::read_to_string(base.join("query-dir")).unwrap());
        assert_eq!(fs::read(&shared).unwrap(), live);
        assert_eq!(fs::metadata(&marker).unwrap().len(), 0);
        assert!(!f.paths.gemini_dir().join(UnixLayout::Legacy.cli()).exists());
        assert!(!base.join("active-usage").exists());
        assert!(!base.join("native-status-called").exists());
        assert!(!queried.join(UnixLayout::Legacy.cli()).exists());
        let after = store.load().unwrap();
        if mixed {
            assert!(rows[0].error.is_some());
            assert!(rows[0].quota_identity.is_none());
            assert_eq!(after.credentials, before.credentials);
            assert!(queried.join(UnixLayout::Unified.cli()).exists());
            assert!(queried.join(UnixLayout::Legacy.desktop()).exists());
        } else {
            assert!(rows[0].error.is_none());
            let account = after.select_account("other").unwrap();
            let slot = after.preferred_route(&account).unwrap();
            assert_eq!(slot.token_payload.token.refresh_token, "rotated-other");
            assert_eq!(
                rows[0].quota_identity.as_deref(),
                Some(slot.credential_id.as_str())
            );
            assert!(!queried.exists());
        }
    }
}

#[test]
fn job_queries_reuse_the_account_query_and_query_other_bound_credentials() {
    let f = job_fixture_with_sibling_refresh("original-backup");
    let binary = mock_agy(f._temp.path());
    let managed_home = |id: &str| {
        crate::journal::home_string(
            &f.paths
                .agy_homes_dir()
                .join(crate::agy::slots::managed_home_name(id)),
        )
    };
    let mut sibling = f.binding.clone();
    sibling.job_id = "sibling".into();
    sibling.credential_id = Some(f.sibling.clone());
    sibling.home_dir = managed_home(&f.sibling);
    let mut missing = f.binding.clone();
    missing.job_id = "missing".into();
    missing.credential_id = Some("missing-credential".into());
    missing.home_dir = managed_home("missing-credential");
    let bindings = [f.binding.clone(), sibling, missing];
    let (entries, jobs) =
        query_all_with_jobs_with(&f.paths, &bindings, 5, Some(&binary), no_active_fixture).unwrap();

    let work = entries.iter().find(|entry| entry.alias == "work").unwrap();
    assert!(work.buckets.gemini_weekly.is_some());
    assert_eq!(
        jobs.keys().map(String::as_str).collect::<Vec<_>>(),
        ["job", "missing", "sibling"]
    );
    // The account already reported this slot, so the job reuses that entry verbatim.
    assert_eq!(jobs["sibling"], *work);
    // The bound credential is not the preferred slot, so it gets its own query.
    assert!(jobs["job"].error.is_none(), "{:?}", jobs["job"].error);
    assert!(jobs["job"].buckets.gemini_weekly.is_some());
    assert!(!jobs["job"].active);
    // A binding that no longer resolves keeps its own error instead of borrowing quota.
    let error = jobs["missing"].error.as_ref().unwrap();
    assert_eq!(jobs["missing"].alias, "work");
    assert!(jobs["missing"].buckets.gemini_5h.is_none());
    assert!(!error.message.contains("executable"), "{error:?}");
    // One query per distinct credential: work's preferred slot, other's slot, and the
    // job's own slot. A second query for the reused slot would make this four.
    assert_eq!(
        fs::read_to_string(f._temp.path().join("usage-calls"))
            .unwrap()
            .len(),
        3
    );
}

#[test]
fn job_queries_mark_the_bound_alias_even_when_the_account_has_a_healthy_slot() {
    use crate::agy::slots::CredentialHealth;

    for (missing, revoke, disable) in [
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        let f = job_fixture();
        let store = AgyStore::new(&f.paths);
        let mut vault = store.load().unwrap();
        let mut binding = f.binding.clone();
        if missing {
            binding.credential_id = Some("missing-credential".into());
            binding.home_dir = crate::journal::home_string(
                &f.paths
                    .agy_homes_dir()
                    .join(crate::agy::slots::managed_home_name("missing-credential")),
            );
        }
        if revoke {
            vault.revoke_slot(&f.primary).unwrap();
        }
        if disable {
            vault
                .accounts
                .iter_mut()
                .find(|account| account.sub == f.work_sub)
                .unwrap()
                .disabled = true;
        }
        store.save(&vault).unwrap();
        // Offline keeps the query away from any AGY binary.
        let entries =
            query_for_job_with(&f.paths, &binding, true, 5, None, no_active_fixture).unwrap();
        let primary = &entries[0];
        assert_eq!(primary.alias, "work");
        let error = primary.error.as_ref().unwrap();
        assert!(!error.message.contains("executable"), "{error:?}");
        assert!(
            error.code == acct_protocol::error_codes::INVALID_ARGS
                || error.code == acct_protocol::error_codes::CREDENTIAL_INVALID
                || error.code == acct_protocol::error_codes::PREFLIGHT_BLOCKED
        );
        assert!(!primary.active);
        // Alternatives stay available for a different binding.
        let other = entries.iter().find(|entry| entry.alias == "other").unwrap();
        assert_eq!(other.error.as_ref().unwrap().code, "OFFLINE");
        assert_eq!(
            store.load().unwrap().slot(&f.sibling).unwrap().health,
            CredentialHealth::Valid
        );
    }
}

#[test]
fn quota_skips_busy_slots_and_keeps_independent_rotations_in_order() {
    let f = job_fixture_with_sibling_refresh("original-backup");
    let binary = mock_agy(f._temp.path());
    let store = AgyStore::new(&f.paths);
    let lock = crate::vault::OperationLock::at(
        &f.paths.agy_homes_dir(),
        &format!(".{}.lock", crate::agy::slots::managed_home_name(&f.sibling)),
    )
    .unwrap();
    let _guard = store.lock_clear().unwrap();
    let entries = query_all_with(&store, &binary, None, &[], 5).unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.alias.as_str())
            .collect::<Vec<_>>(),
        ["active", "work", "other"]
    );
    assert_eq!(entries[1].error.as_ref().unwrap().code, "PREFLIGHT_BLOCKED");
    assert!(entries[2].error.is_none());
    let vault = store.load().unwrap();
    assert_eq!(
        vault
            .slot(&f.sibling)
            .unwrap()
            .token_payload
            .token
            .refresh_token,
        "original-backup"
    );
    assert_eq!(
        vault.credentials[2].token_payload.token.refresh_token,
        "rotated-other"
    );
    drop(lock);
}

#[test]
fn offline_job_query_does_not_create_run_directories_or_locks() {
    let f = job_fixture();
    let path = f.paths.data_dir.join("operation.lock");
    fs::remove_file(&path).unwrap();
    let entries =
        query_for_job_with(&f.paths, &f.binding, true, 1, None, no_active_fixture).unwrap();
    assert_eq!(entries[0].error.as_ref().unwrap().code, "OFFLINE");
    assert!(!path.exists());
    assert!(!f.paths.agy_homes_dir().exists());
}

#[test]
fn direct_project_is_not_a_missing_quota_even_without_agy() {
    let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = Paths::from_dirs(
        temp.path().join("home"),
        temp.path().join("data"),
        None,
        None,
    );
    let store = AgyStore::new(&paths);
    let token = import_token(temp.path(), "gcp", "original");
    let live = crate::vault::encode_json(&token).unwrap();
    let missing = temp.path().join("unavailable");
    let _lock = store.lock_clear().unwrap();
    for raw in [None, Some(live.as_slice())] {
        let rows = query_direct_with(&store, raw, &["work".into()], 1, Some(&missing)).unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.active, raw.is_some());
        assert_eq!(row.source, AgyQuotaSource::ProjectBilling);
        assert!(row.error.is_none() && row.billing_note.is_some());
        assert_eq!(row.project_id.as_deref(), Some("gcp-project-1"));
        assert_eq!(row.buckets, AgyQuotaBuckets::default());
    }
}

#[test]
fn direct_batch_shares_version_and_serializes_independent_rotations() {
    let f = job_fixture_with_sibling_refresh("original-backup");
    let store = AgyStore::new(&f.paths);
    fs::write(f._temp.path().join("serial-check"), "").unwrap();
    let binary = mock_agy(f._temp.path());
    let _lock = store.lock_clear().unwrap();
    let rows = query_direct_with(
        &store,
        None,
        &["work".into(), "other".into()],
        5,
        Some(&binary),
    )
    .unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows
        .iter()
        .all(|row| row.error.is_none() && row.quota_identity.is_some()));
    assert_eq!(
        fs::read(f._temp.path().join("version-calls")).unwrap(),
        b"1"
    );
    assert_eq!(fs::read(f._temp.path().join("usage-calls")).unwrap(), b"11");
    assert_eq!(fs::read(f._temp.path().join("usage-order")).unwrap(), b"WO");
    assert!(!f._temp.path().join("usage-running").exists());
}

#[test]
fn isolated_quota_never_refreshes_the_shared_live_slot() {
    let f = job_fixture();
    let store = AgyStore::new(&f.paths);
    let _lock = store.lock_clear().unwrap();
    let mut vault = store.load().unwrap();
    let account = vault
        .visible_accounts()
        .into_iter()
        .find(|account| account.alias == "work")
        .unwrap();
    let target = QuotaTarget::preferred(&vault, &account);
    let id = target.slot_id.clone().unwrap();
    let before = vault.slot(&id).unwrap().refresh_hash.clone();
    let rows = query_isolated_targets(
        &store,
        &mut vault,
        &[target],
        &SharedQuota {
            live_slot: Some(id.clone()),
            live_hash: None,
        },
        &f._temp.path().join("must-not-start"),
        &Ok("1.6.0".into()),
        1,
    );
    assert_eq!(rows[0].error.as_ref().unwrap().code, "PREFLIGHT_BLOCKED");
    assert!(rows[0].quota_identity.is_none());
    assert_eq!(
        store.load().unwrap().slot(&id).unwrap().refresh_hash,
        before
    );
}

#[test]
fn direct_selected_agy_usage_leaves_active_and_unselected_slots_alone() {
    let f = job_fixture();
    let store = AgyStore::new(&f.paths);
    let binary = mock_agy(f._temp.path());
    let live = fs::read(f._temp.path().join("work-original.json")).unwrap();
    let _lock = store.lock_clear().unwrap();
    let rows = query_direct_with(&store, Some(&live), &["other".into()], 5, Some(&binary)).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].alias, "other");
    assert!(!rows[0].active && rows[0].error.is_none());
    let vault = store.load().unwrap();
    let other = vault
        .visible_accounts()
        .into_iter()
        .find(|a| a.alias == "other")
        .unwrap();
    assert_eq!(
        rows[0].quota_identity.as_deref(),
        vault
            .preferred_route(&other)
            .map(|slot| slot.credential_id.as_str())
    );
    assert!(!f._temp.path().join("active-usage").exists());
    assert_eq!(fs::read(f._temp.path().join("usage-calls")).unwrap(), b"1");
}

#[test]
fn invalid_or_disabled_filters_do_not_probe_saved_slots() {
    let f = job_fixture();
    let store = AgyStore::new(&f.paths);
    let _lock = store.lock_clear().unwrap();
    let mut vault = store.load().unwrap();
    vault.accounts[0].disabled = true;
    store.save(&vault).unwrap();
    let binary = mock_agy(f._temp.path());
    let bad = query_all_with(&store, &binary, None, &["missing".into()], 5);
    assert!(matches!(bad, Err(CoreError::InvalidArgs(_))));
    let entries = query_all_with(&store, &binary, None, &["work".into()], 5).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].error.as_ref().unwrap().code, "PREFLIGHT_BLOCKED");
    assert!(!f._temp.path().join("usage-calls").exists());
}

#[test]
fn corrupt_rotation_is_retained_and_does_not_discard_other_quota_entries() {
    let f = job_fixture_with_sibling_refresh("original-backup");
    let store = AgyStore::new(&f.paths);
    fs::write(f._temp.path().join("damage-rotation"), "").unwrap();
    let binary = mock_agy(f._temp.path());
    let _lock = store.lock_clear().unwrap();
    let entries = query_all_with(&store, &binary, None, &[], 5).unwrap();
    assert!(entries[0].error.is_some());
    assert!(entries[1]
        .error
        .as_ref()
        .unwrap()
        .message
        .contains("retained"));
    assert!(entries[2].error.is_none());
    assert_eq!(
        fs::read_dir(f.paths.data_dir.join("verify"))
            .unwrap()
            .count(),
        1
    );
    let vault = store.load().unwrap();
    assert_eq!(
        vault
            .slot(&f.sibling)
            .unwrap()
            .token_payload
            .token
            .refresh_token,
        "original-backup"
    );
    assert_eq!(
        vault.credentials[2].token_payload.token.refresh_token,
        "rotated-other"
    );
}

#[test]
fn interrupted_rotation_rejects_quota_before_creating_a_query_home_or_spawning() {
    use crate::agy::slots::managed_home_name;
    let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = Paths::from_dirs(
        temp.path().join("home"),
        temp.path().join("data"),
        None,
        None,
    );
    let store = AgyStore::new(&paths);
    import_token(temp.path(), "gcp", "before");
    let vault = store.load().unwrap();
    let id = &vault.credentials[0].credential_id;
    let home = paths.agy_homes_dir().join(managed_home_name(id));
    for name in [".acct-run-pending", ".acct-handoff-pending"] {
        let marker = home.join(name);
        crate::vault::atomic_write(&marker, b"unfinished").unwrap();
        let result = run_isolated_usage(
            &store,
            &vault,
            Path::new("must-not-spawn"),
            1,
            id,
            &mut entry("work", false),
        );
        assert!(matches!(result, Err(CoreError::RecoveryRequired(_))));
        assert!(!paths.data_dir.join("verify").exists());
        fs::remove_file(marker).unwrap();
    }
}

#[test]
fn shared_current_quota_never_invokes_native_usage_or_status() {
    let f = job_fixture();
    let store = AgyStore::new(&f.paths);
    let binary = mock_agy(f._temp.path());
    let live = fs::read(f._temp.path().join("work-original.json")).unwrap();
    let _lock = store.lock_clear().unwrap();
    let before = store.load().unwrap();
    let rows = query_direct_with(&store, Some(&live), &["work".into()], 5, Some(&binary)).unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert!(row.active && row.snapshot_at.is_none() && row.quota_identity.is_none());
    assert_eq!(
        row.error.as_ref().unwrap().details.as_ref().unwrap()["reason"],
        "shared_login_quota_unsafe"
    );
    assert!(!f._temp.path().join("active-usage").exists());
    assert!(!f._temp.path().join("usage-calls").exists());
    assert!(!f._temp.path().join("native-status-called").exists());
    assert_eq!(store.load().unwrap().credentials, before.credentials);
}

#[test]
fn isolated_quota_rejects_changed_identity_and_keeps_original_grant() {
    let f = job_fixture();
    let store = AgyStore::new(&f.paths);
    let binary = mock_agy(f._temp.path());
    fs::write(f._temp.path().join("change-identity"), b"1").unwrap();
    let _lock = store.lock_clear().unwrap();
    let before = store.load().unwrap();
    let live = fs::read(f._temp.path().join("work-original.json")).unwrap();
    let rows = query_direct_with(&store, Some(&live), &["other".into()], 5, Some(&binary)).unwrap();
    assert!(rows[0].error.is_some());
    assert!(rows[0].quota_identity.is_none());
    let after = store.load().unwrap();
    let (_, original) = before.resolve_switch_target("other").unwrap();
    assert_eq!(
        after.slot(&original.credential_id).unwrap().token_payload,
        original.token_payload
    );
    let pending = &after.pending_refresh[&original.refresh_hash];
    assert_eq!(pending.id_token_email, "unrelated@example.test");
    assert_eq!(pending.token.refresh_token, "rotated-other");
    assert!(!f._temp.path().join("active-usage").exists());
    assert!(after.requires_pending_verification(after.slot(&original.credential_id).unwrap()));
}

#[test]
fn isolated_quota_distinguishes_missing_credential_from_unchanged_identity() {
    let f = job_fixture();
    let store = AgyStore::new(&f.paths);
    let binary = mock_agy(f._temp.path());
    let _lock = store.lock_clear().unwrap();
    let before = store.load().unwrap();
    let live = fs::read(f._temp.path().join("work-original.json")).unwrap();
    let expected = before.select_account("other").unwrap();
    let id = before
        .preferred_route(&expected)
        .unwrap()
        .credential_id
        .clone();
    let keep = f._temp.path().join("keep-credential");
    fs::write(&keep, b"1").unwrap();
    let rows = query_direct_with(&store, Some(&live), &["other".into()], 5, Some(&binary)).unwrap();
    assert!(rows[0].error.is_none());
    assert_eq!(rows[0].quota_identity.as_deref(), Some(id.as_str()));
    assert!(rows[0].buckets.gemini_5h.is_some());
    assert_eq!(store.load().unwrap().credentials, before.credentials);
    assert_eq!(
        fs::read_dir(f.paths.data_dir.join("verify"))
            .unwrap()
            .count(),
        0
    );

    fs::remove_file(keep).unwrap();
    fs::write(f._temp.path().join("remove-credential"), b"1").unwrap();
    let rows = query_direct_with(&store, Some(&live), &["other".into()], 5, Some(&binary)).unwrap();
    assert!(rows[0]
        .error
        .as_ref()
        .unwrap()
        .message
        .contains("removed the isolated quota credential"));
    assert!(rows[0].quota_identity.is_none());
    assert_eq!(store.load().unwrap().credentials, before.credentials);
    assert_eq!(
        fs::read_dir(f.paths.data_dir.join("verify"))
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn quota_two_file_sources_must_agree_and_isolated_conflict_preserves_vault() {
    use super::super::slots::{read_quota_file_sources, JETSKI_TOKEN_PATH, TOKEN_PATH};
    let f = job_fixture();
    let store = AgyStore::new(&f.paths);
    let binary = mock_agy(f._temp.path());
    let live = fs::read(f._temp.path().join("work-original.json")).unwrap();
    let other = fs::read(f._temp.path().join("other-original-other.json")).unwrap();
    let dir = f._temp.path().join("both");
    fs::create_dir_all(dir.join(TOKEN_PATH).parent().unwrap()).unwrap();
    fs::write(dir.join(TOKEN_PATH), &live).unwrap();
    fs::write(dir.join(JETSKI_TOKEN_PATH), &other).unwrap();
    assert!(read_quota_file_sources(&dir, false, None).is_err());
    fs::write(dir.join(JETSKI_TOKEN_PATH), &live).unwrap();
    assert!(read_quota_file_sources(&dir, false, None)
        .unwrap()
        .is_some());
    fs::remove_file(dir.join(TOKEN_PATH)).unwrap();
    assert!(read_quota_file_sources(&dir, true, None).is_err());
    let _lock = store.lock_clear().unwrap();
    let before = store.load().unwrap();
    fs::write(f._temp.path().join("second-conflict"), b"1").unwrap();
    let rows = query_direct_with(&store, Some(&live), &["other".into()], 5, Some(&binary)).unwrap();
    assert!(
        rows[0].error.is_some()
            && rows[0].quota_identity.is_none()
            && rows[0].snapshot_at.is_none()
    );
    assert_eq!(rows[0].buckets, AgyQuotaBuckets::default());
    assert_eq!(store.load().unwrap().credentials, before.credentials);
    assert_eq!(
        fs::read_dir(f.paths.data_dir.join("verify"))
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn quota_shared_guard_refuses_duplicate_ids_and_known_rotation_chain() {
    use super::super::slots::refresh_hash;
    let f = job_fixture();
    let store = AgyStore::new(&f.paths);
    let binary = mock_agy(f._temp.path());
    let live = fs::read(f._temp.path().join("work-original.json")).unwrap();
    let _lock = store.lock_clear().unwrap();
    let saved = store.load().unwrap();
    for pending in [false, true] {
        let mut vault = saved.clone();
        let other = vault.select_account("other").unwrap();
        let id = vault.preferred_route(&other).unwrap().credential_id.clone();
        let old = parse_cli_token(&live).unwrap();
        let old_hash = refresh_hash(&old);
        let slot = vault
            .credentials
            .iter_mut()
            .find(|s| s.credential_id == id)
            .unwrap();
        if pending {
            vault
                .pending_refresh
                .insert(old_hash, slot.token_payload.clone());
        } else {
            slot.token_payload.token.refresh_token = old.token.refresh_token.clone();
            slot.refresh_hash = refresh_hash(&slot.token_payload);
        }
        store.save(&vault).unwrap();
        let rows =
            query_direct_with(&store, Some(&live), &["other".into()], 5, Some(&binary)).unwrap();
        assert_eq!(rows[0].error.as_ref().unwrap().code, "PREFLIGHT_BLOCKED");
        assert!(rows[0].quota_identity.is_none());
        assert!(!f._temp.path().join("usage-calls").exists());
        assert_eq!(store.load().unwrap().credentials, vault.credentials);
    }
}

#[test]
fn sparse_cli_cannot_hide_other_source_identity_or_route_conflicts() {
    for marker in ["sparse-cli-other-email", "sparse-cli-other-route"] {
        let f = job_fixture();
        let store = AgyStore::new(&f.paths);
        let binary = mock_agy(f._temp.path());
        let live = fs::read(f._temp.path().join("work-original.json")).unwrap();
        let _lock = store.lock_clear().unwrap();
        let mut before = store.load().unwrap();
        let id = before
            .preferred_route(&before.select_account("other").unwrap())
            .unwrap()
            .credential_id
            .clone();
        before
            .credentials
            .iter_mut()
            .find(|slot| slot.credential_id == id)
            .unwrap()
            .token_payload
            .auth_method = Some(super::super::slots::AuthMethod::Consumer);
        store.save(&before).unwrap();
        fs::write(f._temp.path().join(marker), b"1").unwrap();
        let rows =
            query_direct_with(&store, Some(&live), &["other".into()], 5, Some(&binary)).unwrap();
        let row = &rows[0];
        assert!(row.error.is_some(), "{marker}");
        assert!(
            row.quota_identity.is_none() && row.snapshot_at.is_none() && row.billing_note.is_none()
        );
        assert_eq!(row.buckets, AgyQuotaBuckets::default());
        let after = store.load().unwrap();
        let original = before.slot(&id).unwrap();
        assert_eq!(
            after.slot(&id).unwrap().token_payload,
            original.token_payload
        );
        assert!(after.requires_pending_verification(after.slot(&id).unwrap()));
        let pending = &after.pending_refresh[&original.refresh_hash];
        assert_eq!(pending.token.refresh_token, "rotated-other");
        if marker == "sparse-cli-other-email" {
            assert_eq!(pending.id_token_email, "unrelated@example.test");
        } else {
            assert_eq!(pending.project_id.as_deref(), Some("unrelated-project"));
        }
    }
}

#[test]
fn isolated_quota_holds_exact_grant_through_persistence_and_fences_unknown_or_rotation() {
    for mode in ["keep-credential", "rotate", "remove-credential"] {
        let f = job_fixture();
        let store = AgyStore::new(&f.paths);
        let second_paths = Paths::from_dirs(
            f._temp.path().join("home"),
            f._temp.path().join("copied-data"),
            None,
            None,
        );
        crate::vault::create_private_dir(&second_paths.data_dir).unwrap();
        let copy = AgyStore::new(&second_paths);
        let binary = mock_agy(f._temp.path());
        if mode != "rotate" {
            fs::write(f._temp.path().join(mode), b"1").unwrap();
        }
        let _lock = store.lock_clear().unwrap();
        let mut vault = store.load().unwrap();
        let slot = vault.slot(&f.primary).unwrap().clone();
        let other = vault.slot(&f.sibling).unwrap().token_payload.clone();
        let mut row = entry("work", false);
        row.agy_version = Some(version(&binary, 5).unwrap());
        let query = run_isolated_usage(&store, &vault, &binary, 5, &f.primary, &mut row).unwrap();
        assert_eq!(fs::read(f._temp.path().join("usage-calls")).unwrap(), b"1");
        assert!(copy.acquire_grant(&slot.token_payload).is_err());
        assert!(copy.acquire_grant(&other).is_ok());
        let persisted = persist_usage(&store, &mut vault, query);
        assert_eq!(persisted.is_ok(), mode != "remove-credential");
        assert_eq!(
            copy.acquire_grant(&slot.token_payload).is_ok(),
            mode == "keep-credential"
        );
        if mode == "rotate" {
            let current = store
                .load()
                .unwrap()
                .slot(&f.primary)
                .unwrap()
                .token_payload
                .clone();
            assert_ne!(
                current.token.refresh_token,
                slot.token_payload.token.refresh_token
            );
            assert!(copy.acquire_grant(&current).is_ok());
        }
        assert!(copy.acquire_grant(&other).is_ok());
    }
}

#[test]
fn successful_native_exit_with_invalid_quota_response_cannot_clear_original_grant() {
    let f = job_fixture();
    let store = AgyStore::new(&f.paths);
    let binary = mock_agy(f._temp.path());
    fs::write(f._temp.path().join("keep-credential"), b"1").unwrap();
    fs::write(f._temp.path().join("usage.json"), b"{").unwrap();
    let _lock = store.lock_clear().unwrap();
    let mut vault = store.load().unwrap();
    let original = vault.slot(&f.primary).unwrap().token_payload.clone();
    let mut row = entry("work", false);
    row.agy_version = Some(version(&binary, 5).unwrap());
    let query = run_isolated_usage(&store, &vault, &binary, 5, &f.primary, &mut row).unwrap();
    assert!(!query.completed);
    assert!(persist_usage(&store, &mut vault, query).is_err());
    assert!(store.acquire_grant(&original).is_err());
}

// Unlike a malformed RPC response, this response is valid; only the subprocess
// outcome distinguishes it from the already-covered positive, unchanged grant.
#[cfg(any(windows, target_os = "linux"))]
#[test]
fn valid_quota_from_zero_exit_wrapper_does_not_clear_grant_after_helper_failure() {
    let f = job_fixture();
    let store = AgyStore::new(&f.paths);
    let binary = mock_agy(f._temp.path());
    fs::write(f._temp.path().join("keep-credential"), b"1").unwrap();
    fs::write(f._temp.path().join("launch-failing-helper"), b"1").unwrap();
    let _lock = store.lock_clear().unwrap();
    let mut vault = store.load().unwrap();
    let original = vault.slot(&f.primary).unwrap().token_payload.clone();
    let mut row = entry("work", false);
    row.agy_version = Some(version(&binary, 5).unwrap());
    let query = run_isolated_usage(&store, &vault, &binary, 5, &f.primary, &mut row).unwrap();
    assert!(f._temp.path().join("helper-failed").is_file());
    assert!(!query.completed);
    assert!(matches!(
        persist_usage(&store, &mut vault, query),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert!(store.acquire_grant(&original).is_err());
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn native_refresh_needs_successful_tree_as_well_as_root_status() {
    use crate::agy::slots::{AgyCliRunner, NativeAgyRunner};

    let dir = tempfile::tempdir().unwrap();
    let binary = mock_agy(dir.path());
    let cli = NativeAgyRunner { binary: &binary };
    // This tests only the native call. Production separately verifies the newly
    // written access token and identity before considering the original grant complete.
    cli.refresh(dir.path()).unwrap();
    fs::write(dir.path().join("launch-failing-helper"), b"1").unwrap();
    assert!(matches!(
        cli.refresh(dir.path()),
        Err(CoreError::RecoveryRequired(_))
    ));
    assert!(dir.path().join("helper-failed").is_file());
}

#[test]
fn missing_quota_binary_releases_grant_for_next_real_dispatch() {
    let f = job_fixture();
    let store = AgyStore::new(&f.paths);
    let missing = f
        ._temp
        .path()
        .join(format!("nonexistent-agy{}", std::env::consts::EXE_SUFFIX));
    let _lock = store.lock_clear().unwrap();
    let mut vault = store.load().unwrap();
    let original = vault.slot(&f.primary).unwrap().token_payload.clone();
    let mut row = entry("work", false);
    row.agy_version = Some(if cfg!(windows) { "1.6.0" } else { "1.5.27" }.into());
    assert!(matches!(
        run_isolated_usage(&store, &vault, &missing, 5, &f.primary, &mut row),
        Err(CoreError::ProviderNotStarted(_))
    ));
    assert!(fs::read_dir(f.paths.data_dir.join("verify"))
        .unwrap()
        .next()
        .is_none());
    assert!(store.acquire_grant(&original).is_ok());
    let binary = mock_agy(f._temp.path());
    fs::write(f._temp.path().join("keep-credential"), b"1").unwrap();
    let query = run_isolated_usage(&store, &vault, &binary, 5, &f.primary, &mut row).unwrap();
    assert!(query.completed);
    persist_usage(&store, &mut vault, query).unwrap();
    assert!(store.acquire_grant(&original).is_ok());
}

#[cfg(unix)]
#[test]
fn private_quota_accepts_single_alternate_only_with_positive_identity_route_and_terminal() {
    use crate::agy::slots::UnixLayout;
    use crate::agy::slots::{AgyCliRunner, AgyIdentity, CredentialHealth, UserInfoClient};
    struct ConfirmKnownLayout;
    impl AgyCliRunner for ConfirmKnownLayout {
        fn refresh(&self, dir: &Path) -> Result<(), CoreError> {
            let mut token = crate::agy::slots::read_isolated_token(dir)?.unwrap();
            token.token.access_token = "new-access".into();
            crate::agy::slots::write_isolated_token(dir, &token)
        }
    }
    impl UserInfoClient for ConfirmKnownLayout {
        fn userinfo(&self, access: &str) -> Result<AgyIdentity, CoreError> {
            assert_eq!(access, "new-access");
            Ok(AgyIdentity {
                email: "other@example.test".into(),
                sub: "fixture-other@example.test".into(),
            })
        }
    }
    for mode in [
        "success",
        "imported-unverified-subject",
        "alternate-wrong-owner",
        "alternate-wrong-route",
        "alternate-unknown",
    ] {
        let f = job_fixture();
        let store = AgyStore::new(&f.paths);
        let base = f._temp.path();
        fs::write(base.join("unified-fixture"), b"1").unwrap();
        fs::write(base.join("alternate-layout"), b"1").unwrap();
        if mode != "success" {
            fs::write(base.join(mode), b"1").unwrap();
        }
        let binary = mock_agy(base);
        let _lock = store.lock_clear().unwrap();
        let mut vault = store.load().unwrap();
        let id = vault.credentials[2].credential_id.clone();
        if mode == "imported-unverified-subject" {
            let slot = vault.slot(&id).unwrap();
            assert_eq!(slot.health, CredentialHealth::Unverified);
            assert_eq!(slot.last_verified_at, 0);
        } else {
            store
                .verify_slot(&mut vault, &id, &ConfirmKnownLayout, &ConfirmKnownLayout)
                .expect("synthetic verification succeeds");
            assert_eq!(vault.slot(&id).unwrap().health, CredentialHealth::Valid);
            assert!(vault.slot(&id).unwrap().last_verified_at > 0);
        }
        let original = vault.slot(&id).unwrap().token_payload.clone();
        let mut row = entry("other", false);
        row.agy_version = Some("1.6.4".into());
        let query = run_isolated_usage(&store, &vault, &binary, 5, &id, &mut row).unwrap();
        let profile = query.dir.path().to_owned();
        assert!(profile.join(UnixLayout::Legacy.cli()).is_file());
        assert!(!profile.join(UnixLayout::Unified.cli()).exists());
        let result = persist_usage(&store, &mut vault, query);
        let saved = store.load().unwrap();
        if mode == "success" {
            assert!(result.is_ok(), "{result:?}");
            assert_eq!(
                saved.slot(&id).unwrap().token_payload.token.refresh_token,
                "rotated-other"
            );
            assert!(!profile.exists());
        } else {
            let error = result.expect_err("unconfirmed alternate must fail");
            if mode == "imported-unverified-subject" {
                assert!(matches!(error, CoreError::RecoveryRequired(_)));
                assert!(error
                    .to_string()
                    .contains("previously verified authorization"));
            }
            assert_eq!(saved.slot(&id).unwrap().token_payload, original);
            assert!(profile.exists());
        }
        assert!(store.acquire_grant(&original).is_err());
    }
}
