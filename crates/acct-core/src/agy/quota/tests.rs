use std::fs;

use super::*;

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
        ("1.5.27", true),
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
    let path = write_binary("1.5.27");
    let active = query(Some(&path), 5, None);
    assert!(active.error.is_none(), "{:?}", active.error);
    assert!(active.active);
    assert_eq!(active.agy_version.as_deref(), Some("1.5.27"));
    assert!(active.snapshot_at.is_some());
    let path = write_binary("1.5.26");
    let error = query(Some(&path), 5, None).error.unwrap();
    assert!(error.message.contains("1.5.27"));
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
    let error = usage(&path, 5, &mut entry("active", true), None).unwrap_err();
    assert!(matches!(error, CoreError::CredentialInvalid(_)));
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
    let (name, script) = ("agy.cmd", "@echo off\r\nif \"%~1\"==\"--version\" (echo 1.5.27& exit /b 0)\r\n:waiting\r\ngoto waiting\r\n");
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
    let entry = query(Some(&path), 1, None);
    assert_eq!(entry.agy_version.as_deref(), Some("1.5.27"));
    assert_eq!(entry.error.unwrap().message, "AGY usage timed out");
}

const MOCK: &str = r####"
use std::{env, fs, path::PathBuf, process};

fn main() {
    let base = env::current_exe().unwrap().parent().unwrap().to_path_buf();
    let args: Vec<String> = env::args().skip(1).collect();
    let first = args.first().map(String::as_str).unwrap_or_default();
    if first == "--version" {
        print!("1.5.27");
        return;
    }
    if args.get(1).is_some_and(|arg|arg=="login") {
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
    let token = dir.join("antigravity-cli/antigravity-oauth-token");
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
    if let Ok(message) = fs::read_to_string(base.join("reject")) {
        eprintln!("{message}");
        process::exit(4);
    }
    assert!(raw.contains("original"));
    fs::write(
        &token,
        raw.replace("original", "rotated").replace("old-access", "new-access"),
    )
    .unwrap();
    if base.join("damage-rotation").exists() && raw.contains("original-backup") {
        fs::write(&token, b"{").unwrap();
    }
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
    assert!(
        entries.iter().all(|entry| entry.error.is_none()),
        "{entries:?}"
    );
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
    assert_eq!(slot.agy_version.as_deref(), Some("1.5.27"));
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
        json!({
            "id_token_email": "saved@example.test",
            "token": {"refresh_token": "original"}
        })
        .to_string(),
    )
    .unwrap();
    import(&paths, &source, Some("saved")).unwrap();
    let store = AgyStore::new(&paths);
    let _lock = store.lock_clear().unwrap();
    let mut vault = store.load().unwrap();
    let id = vault.credentials[0].credential_id.clone();
    assert_eq!(vault.credentials[0].health, CredentialHealth::Unverified);
    fs::write(temp.path().join("usage.json"), SAMPLE).unwrap();
    let binary = mock_agy(temp.path());
    let response = temp.path().join("reject");
    for message in [
        "invalid_grant. Visit https://accounts.google.com/appeal?rapt=fixture-secret",
        "invalid_grant. Account verification required.",
    ] {
        vault.accounts[0].status = AccountStatus::Ok;
        store.save(&vault).unwrap();
        fs::write(&response, message).unwrap();
        let mut entries = query_all_with(&store, &binary, None, &[], 5).unwrap();
        let error = entries.remove(1).error.unwrap();
        assert_eq!(error.code, acct_protocol::error_codes::PREFLIGHT_BLOCKED);
        assert_eq!(error.details, Some(json!({"reason": "action_required"})));
        assert!(!error.message.contains("fixture-secret"));
        vault = store.load().unwrap();
        assert_eq!(vault.accounts[0].status, AccountStatus::ValidationRequired);
        assert_eq!(
            vault.slot(&id).unwrap().health,
            CredentialHealth::Unverified
        );
    }

    fs::write(response, "invalid_grant").unwrap();
    let mut entries = query_all_with(&store, &binary, None, &[], 5).unwrap();
    assert_eq!(
        entries.remove(1).error.unwrap().code,
        acct_protocol::error_codes::CREDENTIAL_INVALID
    );
    let vault = store.load().unwrap();
    assert_eq!(vault.slot(&id).unwrap().health, CredentialHealth::Revoked);
    assert_eq!(vault.accounts[0].status, AccountStatus::Revoked);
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
        "project_id": "gcp-project-1",
        "location": "us-central1",
        "user_tier": "standard",
        "token": {"refresh_token": refresh, "access_token": "old-access"}
    }))
    .unwrap();
    fs::write(&file, &raw).unwrap();
    import(&paths, &file, Some("work")).unwrap();
    parse_cli_token(&raw).unwrap()
}

#[test]
fn business_slots_without_a_consumer_quota_summary_keep_the_credential() {
    use crate::agy::slots::CredentialHealth;

    for (method, response) in [
        (
            "gcp",
            r#"{"status":"SUCCESS","message":"no quota summary is available for this account","command":{"data":{"groups":[]}}}"#,
        ),
        (
            "business",
            r#"{"status":"SUCCESS","command":{"data":{"groups":[]}}}"#,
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
        import_token(temp.path(), method, "original");
        let id = store.load().unwrap().credentials[0].credential_id.clone();
        fs::write(temp.path().join("usage.json"), response).unwrap();
        let binary = mock_agy(temp.path());

        let _lock = store.lock_clear().unwrap();
        let entries = query_all_with(&store, &binary, None, &[], 5).unwrap();
        let entry = entries
            .iter()
            .find(|entry| entry.alias == "work")
            .expect("the saved business account is queried");
        assert!(entry.error.is_none(), "{:?}", entry.error);
        assert_eq!(entry.auth_method.as_deref(), Some(method));
        assert_eq!(entry.project_id.as_deref(), Some("gcp-project-1"));
        assert_eq!(entry.location.as_deref(), Some("us-central1"));
        assert_eq!(entry.user_tier.as_deref(), Some("standard"));
        assert_eq!(
            entry.billing_note.as_deref(),
            Some("GCP project billing (fallback)")
        );
        assert_eq!(entry.buckets, AgyQuotaBuckets::default());
        assert!(entry.snapshot_at.is_some());
        assert_eq!(
            store.load().unwrap().slot(&id).unwrap().health,
            CredentialHealth::Unverified
        );

        // A plain grant error still revokes the business slot.
        fs::write(temp.path().join("reject"), "invalid_grant").unwrap();
        let entries = query_all_with(&store, &binary, None, &[], 5).unwrap();
        let entry = entries.iter().find(|entry| entry.alias == "work").unwrap();
        assert_eq!(
            entry.error.as_ref().unwrap().code,
            acct_protocol::error_codes::CREDENTIAL_INVALID
        );
        assert_eq!(
            store.load().unwrap().slot(&id).unwrap().health,
            CredentialHealth::Revoked
        );
    }
}

#[test]
fn business_account_challenges_stay_action_required_without_a_quota_summary() {
    use crate::agy::slots::CredentialHealth;

    let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = Paths::from_dirs(
        temp.path().join("home"),
        temp.path().join("data"),
        None,
        None,
    );
    let store = AgyStore::new(&paths);
    import_token(temp.path(), "business", "original");
    let id = store.load().unwrap().credentials[0].credential_id.clone();
    fs::write(
        temp.path().join("usage.json"),
        r#"{"status":"SUCCESS","command":{"data":{"groups":[]}}}"#,
    )
    .unwrap();
    fs::write(
        temp.path().join("reject"),
        "no quota summary is available. Account verification required.",
    )
    .unwrap();
    let binary = mock_agy(temp.path());
    let _lock = store.lock_clear().unwrap();
    let entries = query_all_with(&store, &binary, None, &[], 5).unwrap();
    let entry = entries.iter().find(|entry| entry.alias == "work").unwrap();
    let error = entry.error.as_ref().unwrap();
    assert_eq!(error.code, acct_protocol::error_codes::PREFLIGHT_BLOCKED);
    assert_eq!(
        error.details,
        Some(serde_json::json!({"reason": "action_required"}))
    );
    assert!(entry.billing_note.is_none());
    assert_eq!(
        store.load().unwrap().slot(&id).unwrap().health,
        CredentialHealth::Unverified
    );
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
    // A business account with real consumer buckets keeps them.
    assert!(active.buckets.gemini_weekly.is_some());
    assert!(active.billing_note.is_none());
}

#[test]
fn a_success_status_never_hides_challenges_behind_the_business_fallback() {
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
        import_token(temp.path(), "business", "original");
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
    let entries = offline_entries(&paths).unwrap();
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
    let entries = offline_entries(&paths).unwrap();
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
    let entries = offline_entries(&paths).unwrap();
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
    let entries = offline_entries(&paths).unwrap();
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
    let entries = offline_entries(&paths).unwrap();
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
fn job_queries_read_the_exact_bound_credential_and_list_alternatives() {
    let f = job_fixture();
    let store = AgyStore::new(&f.paths);
    let binary = mock_agy(f._temp.path());
    let entries = query_for_job_with(&f.paths, &f.binding, false, 5, Some(&binary)).unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|entry| (entry.alias.as_str(), entry.error.is_some()))
            .collect::<Vec<_>>(),
        [("work", false), ("other", false)]
    );
    assert_eq!(entries[0].agy_version.as_deref(), Some("1.5.27"));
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
    let (entries, jobs) = query_all_with_jobs_with(&f.paths, &bindings, 5, Some(&binary)).unwrap();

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
        let entries = query_for_job(&f.paths, &binding, true, 5).unwrap();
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
    let entries = query_for_job(&f.paths, &f.binding, true, 1).unwrap();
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
    assert!(entries[0].error.is_none());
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
fn confirmed_native_channel_drift_clears_the_active_alias_without_mutating_the_vault() {
    let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = Paths::from_dirs(
        temp.path().join("home"),
        temp.path().join("data"),
        None,
        None,
    );
    let store = AgyStore::new(&paths);
    let gcp = import_token(temp.path(), "gcp", "original");
    let live = crate::vault::encode_json(&gcp).unwrap();
    let binary = mock_agy(temp.path());
    let _lock = store.lock_clear().unwrap();
    let saved = store.load().unwrap();
    fs::write(temp.path().join("usage.json"), SAMPLE).unwrap();
    for (native, expected, project) in [
        ("Logged in as fixture (Google OAuth).", "consumer", None),
        (
            "Logged in as fixture (Project: another-project, Location: global).",
            "gcp",
            Some("another-project"),
        ),
    ] {
        fs::write(temp.path().join("login-status"), native).unwrap();
        let entries = query_all_with(&store, &binary, Some(&live), &[], 5).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].active);
        assert_eq!(entries[0].alias, "active");
        assert_eq!(entries[0].auth_method.as_deref(), Some(expected));
        assert_eq!(entries[0].project_id.as_deref(), project);
        assert!(entries[0].error.is_none());
        assert!(!entries[1].active);
        assert_eq!(entries[1].alias, "work");
        assert!(entries[1].error.is_some());
        assert!(!temp.path().join("usage-calls").exists());
        assert_eq!(store.load().unwrap().credentials, saved.credentials);
    }
    for (stdout, stderr) in [
        (
            "Logged in as other@example.test (Project: gcp-project-1, Location: global).",
            "",
        ),
        (
            "Logged in as work@example.test (Project: gcp-project-1, Location: global).",
            "Logged in as Google OAuth.",
        ),
    ] {
        fs::write(temp.path().join("login-status"), stdout).unwrap();
        fs::write(temp.path().join("login-stderr"), stderr).unwrap();
        let entries = query_all_with(&store, &binary, Some(&live), &[], 5).unwrap();
        assert_eq!(entries[0].alias, "active");
        assert!(entries[0].auth_method.is_none());
        assert!(entries[0].project_id.is_none());
        assert!(!entries[1].active);
        assert_eq!(store.load().unwrap().credentials, saved.credentials);
    }
    fs::remove_file(temp.path().join("login-stderr")).unwrap();
    fs::write(
        temp.path().join("login-status"),
        "Logged in as work@example.test (Project: gcp-project-1, Location: global).",
    )
    .unwrap();
    let entries = query_all_with(&store, &binary, Some(&live), &[], 5).unwrap();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].active);
    assert_eq!(entries[0].alias, "work");
    assert_eq!(entries[0].location.as_deref(), Some("global"));
    assert_eq!(store.load().unwrap().credentials, saved.credentials);
}
