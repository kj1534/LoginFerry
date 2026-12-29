use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    thread,
};

use acct_protocol::{Envelope, SCHEMA_VERSION};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use tempfile::TempDir;

#[cfg(windows)]
const AGY_TOKEN_FILE: &str = "antigravity-oauth-token-unified";
#[cfg(unix)]
const AGY_TOKEN_FILE: &str = "antigravity-oauth-token";
#[cfg(windows)]
const AGY_TOKEN_PATH: &str = "antigravity-cli/antigravity-oauth-token-unified";
#[cfg(unix)]
const AGY_TOKEN_PATH: &str = "antigravity-cli/antigravity-oauth-token";

// Windows integration tests using native Credential Manager operations must
// only be run under a separate test user/VM; these profile overrides do not
// isolate the OS credential store.
struct Fixture {
    _root: TempDir,
    home: PathBuf,
    bin: PathBuf,
    data: PathBuf,
    desktop: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = TempDir::new_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let home = root.path().join("user");
        let bin = root.path().join("bin");
        let data = root.path().join("acct-data");
        let desktop = root.path().join("desktop-override");
        for path in [&home, &bin] {
            fs::create_dir(path).unwrap();
        }
        Self {
            _root: root,
            home,
            bin,
            data,
            desktop,
        }
    }

    fn executable(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_acct"));
        command
            .current_dir(self._root.path())
            .env("PATH", &self.bin)
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("LOCALAPPDATA", &self.home)
            .env("APPDATA", self.home.join("appdata"))
            .env("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1")
            .args(["--data-dir"])
            .arg(&self.data)
            .args(["--codex-home"])
            .arg(&self.desktop);
        command
    }

    fn invoke(&self, args: &[&str]) -> Output {
        self.executable().args(args).output().unwrap()
    }

    fn slot(&self, alias: &str, auth: bool) -> PathBuf {
        let home = self.home.join(".codex-accounts").join(alias);
        fs::create_dir_all(&home).unwrap();
        fs::write(
            home.join("config.toml"),
            "cli_auth_credentials_store = \"file\"\n",
        )
        .unwrap();
        if auth {
            write_auth(&home, alias);
        }
        home
    }

    fn import_agy_token(&self, alias: &str) -> (Value, PathBuf) {
        let source = self._root.path().join(format!("{alias}-token.json"));
        fs::write(
            &source,
            json!({
                "auth_method": "consumer",
                "id_token_email": format!("{alias}@example.test"),
                "id_token": format!("header.{}.signature", URL_SAFE_NO_PAD.encode(json!({"sub":format!("fixture-{alias}")}).to_string())),
                "token": {"refresh_token": fixture_grant(&source, alias)}
            })
            .to_string(),
        )
        .unwrap();
        let output = self
            .executable()
            .args(["accounts", "import", "agy"])
            .arg(&source)
            .args(["--alias", alias, "--json"])
            .output()
            .unwrap();
        (envelope(output, 0).data.unwrap(), source)
    }

    fn script(&self, name: &str, windows: &str, unix: &str) -> PathBuf {
        #[cfg(windows)]
        let (path, body) = (
            self.bin.join(format!("{name}.cmd")),
            windows.replace('\n', "\r\n"),
        );
        #[cfg(unix)]
        let (path, body) = (self.bin.join(name), format!("#!/bin/sh\n{unix}"));
        let _ = (windows, unix);
        fs::write(&path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        path
    }
}

fn envelope(output: Output, exit: i32) -> Envelope<Value> {
    assert_eq!(
        output.status.code(),
        Some(exit),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1);
    let envelope: Envelope<Value> = serde_json::from_str(stdout).unwrap();
    assert_eq!(envelope.schema_version, SCHEMA_VERSION);
    assert_eq!(envelope.ok, exit == 0);
    assert_eq!(envelope.error.is_none(), exit == 0);
    envelope
}

// The production lock keys on the OS principal and exact refresh grant,
// not HOME or --data-dir. Independent fixtures need distinct grants;
// tests that copy auth bytes still share the same grant.
fn fixture_grant(scope: &Path, alias: &str) -> String {
    format!(
        "fixture-refresh-{alias}-{}",
        URL_SAFE_NO_PAD.encode(scope.as_os_str().as_encoded_bytes())
    )
}

fn write_auth(home: &Path, alias: &str) {
    fs::create_dir_all(home).unwrap();
    let claims = json!({
        "email":format!("{alias}@example.test"),
        "https://api.openai.com/auth":{"chatgpt_user_id":format!("user-{alias}"),"chatgpt_plan_type":"plus"}
    });
    let token = format!(
        "eyJhbGciOiJub25lIn0.{}.signature",
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    fs::write(home.join("auth.json"), json!({
        "tokens":{"id_token":token,"account_id":format!("account-{alias}"),
                  "refresh_token":fixture_grant(home, alias),"access_token":"fixture-access-token"},
        "last_refresh":"2026-12-10T00:00:00Z"
    }).to_string()).unwrap();
}

fn read_only_provider_canaries(f: &Fixture) -> PathBuf {
    let marker = f._root.path().join("native-provider-invoked");
    for provider in ["codex", "agy"] {
        f.script(
            provider,
            "@echo off\necho unexpected>native-provider-invoked\nexit /b 91\n",
            "printf unexpected > native-provider-invoked\nexit 91\n",
        );
    }
    marker
}

#[test]
fn device_inspect_is_path_independent_and_common_invalid_data_still_blocks_overview() {
    use acct_protocol::DeviceInspectData;
    let f = Fixture::new();
    let canary = read_only_provider_canaries(&f);
    let unavailable = f._root.path().join("unavailable-profile");
    fs::write(&f.data, b"synthetic common data must be a directory").unwrap();
    let response = envelope(
        f.executable()
            .env("HOME", &unavailable)
            .env("USERPROFILE", &unavailable)
            .env("LOCALAPPDATA", &unavailable)
            .args(["--json", "device", "inspect"])
            .output()
            .unwrap(),
        0,
    );
    assert_eq!(response.command, "device");
    let device: DeviceInspectData = serde_json::from_value(response.data.unwrap()).unwrap();
    assert_eq!(device.cli_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(device.independent_providers, 1);
    assert_eq!(device.codex_switch_intent, 1);
    assert_eq!(device.agy_switch_intent, 1);
    assert_eq!(device.recovery_inspection, 2);
    assert_eq!(device.codex_resume_lease, 1);
    assert!(!unavailable.exists());

    // The same invalid shared data root is not a provider-specific fault.
    let failure = envelope(
        f.invoke(&["--json", "status", "--overview", "--independent-providers"]),
        2,
    );
    assert_eq!(failure.command, "status");
    assert!(failure.data.is_none());
    assert_eq!(
        fs::read(&f.data).unwrap(),
        b"synthetic common data must be a directory"
    );
    assert!(!canary.exists());
}

#[test]
fn resume_lease_inspect_is_read_only_and_hidden_worker_is_not_a_public_replay_command() {
    use acct_protocol::{
        valid_desktop_resume_lease_inspection, DesktopResumeLeaseInspection,
        DesktopResumeLeaseState,
    };
    let f = Fixture::new();
    fs::create_dir(&f.desktop).unwrap();
    let canary = read_only_provider_canaries(&f);
    let observed = envelope(f.invoke(&["--json", "jobs", "resume-lease-inspect"]), 0);
    assert_eq!(observed.command, "jobs");
    let lease: DesktopResumeLeaseInspection =
        serde_json::from_value(observed.data.unwrap()).unwrap();
    assert!(valid_desktop_resume_lease_inspection(&lease));
    assert_eq!(lease.state, DesktopResumeLeaseState::NoRecord);
    assert!(lease.phase.is_none() && !lease.can_release);
    assert!(!f.data.exists());
    let invalid = envelope(
        f.invoke(&["--json", "jobs", "resume-lease-release", "unreviewed"]),
        2,
    );
    assert!(invalid.error.is_some());
    assert!(!f.data.exists());
    let help = f.invoke(&["jobs", "--help"]);
    assert!(help.status.success());
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("resume-lease-inspect") && text.contains("resume-lease-release"));
    assert!(!text.contains("resume-supervise"));
    assert!(!canary.exists());
}

#[test]
fn independent_overview_and_disk_only_agy_survive_invalid_explicit_codex_parent_without_fallback() {
    use acct_protocol::{
        valid_independent_overview, valid_recovery_inspection, AccountProvider, AccountsListData,
        ReadKnowledge, RecoveryInspection, RecoveryState, StatusData,
    };
    let mut f = Fixture::new();
    let canary = read_only_provider_canaries(&f);
    // Import only a fabricated file-backed credential in the isolated fixture.
    // Fixture::executable sets AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1, so Windows
    // roster reads do not access the real Credential Manager.
    f.import_agy_token("synthetic-agy-kept");
    f.slot("unselected-codex-fallback", true);
    let unavailable_parent = f._root.path().join("codex-parent-is-file");
    fs::write(&unavailable_parent, b"synthetic invalid Codex parent").unwrap();
    f.desktop = unavailable_parent.join("nested");

    let response = envelope(
        f.invoke(&["--json", "status", "--overview", "--independent-providers"]),
        0,
    );
    let status: StatusData = serde_json::from_value(response.data.unwrap()).unwrap();
    assert!(valid_independent_overview(&status));
    let evidence = status.independent_providers.as_ref().unwrap();
    assert_eq!(evidence.codex.roster, ReadKnowledge::Unknown);
    assert_eq!(evidence.agy.roster, ReadKnowledge::Known);
    assert!(status.providers.codex.active.is_none());
    assert!(status.providers.codex.headless_slots.is_empty());
    let rows = status.accounts.as_ref().unwrap();
    assert!(rows
        .iter()
        .all(|row| row.provider != AccountProvider::Codex));
    assert!(rows
        .iter()
        .any(|row| row.provider == AccountProvider::Agy && row.alias == "synthetic-agy-kept"));

    let response = envelope(
        f.invoke(&["--json", "accounts", "list", "agy", "--disk-only"]),
        0,
    );
    let agy: AccountsListData = serde_json::from_value(response.data.unwrap()).unwrap();
    assert!(agy
        .accounts
        .iter()
        .any(|row| row.alias == "synthetic-agy-kept"));
    assert!(agy
        .accounts
        .iter()
        .all(|row| row.provider == AccountProvider::Agy));
    envelope(
        f.invoke(&["--json", "accounts", "list", "codex", "--disk-only"]),
        2,
    );

    let response = envelope(f.invoke(&["--json", "recovery", "inspect", "codex"]), 0);
    let recovery: RecoveryInspection = serde_json::from_value(response.data.unwrap()).unwrap();
    assert!(valid_recovery_inspection(&recovery));
    assert_eq!(recovery.provider, AccountProvider::Codex);
    assert!(recovery
        .sources
        .iter()
        .all(|source| source.state == RecoveryState::Unknown));
    let binding = "a".repeat(64);
    envelope(
        f.invoke(&["--json", "recovery", "apply", "codex", &binding]),
        2,
    );
    // A syntactically valid but unreviewed AGY generation fails for its own
    // recovery scope, not for the unrelated bad Codex path.
    envelope(
        f.invoke(&["--json", "recovery", "apply", "agy", &binding]),
        3,
    );
    assert_eq!(
        fs::read(&unavailable_parent).unwrap(),
        b"synthetic invalid Codex parent"
    );
    assert!(!canary.exists());
}

#[test]
fn independent_overview_and_disk_only_codex_survive_malformed_agy_vault() {
    use acct_protocol::{
        valid_independent_overview, AccountProvider, AccountsListData, ReadKnowledge, StatusData,
    };
    let f = Fixture::new();
    let canary = read_only_provider_canaries(&f);
    let slot = f.slot("synthetic-codex-kept", true);
    let original = fs::read(slot.join("auth.json")).unwrap();
    fs::create_dir_all(&f.data).unwrap();
    let vault = f.data.join(if cfg!(windows) {
        "agy-vault.dpapi"
    } else {
        "agy-vault.json"
    });
    let opaque = b"SYNTHETIC_MALFORMED_AGY_VAULT";
    fs::write(&vault, opaque).unwrap();

    let response = f.invoke(&["--json", "status", "--overview", "--independent-providers"]);
    assert!(!String::from_utf8_lossy(&response.stdout).contains("SYNTHETIC_MALFORMED_AGY_VAULT"));
    assert!(!String::from_utf8_lossy(&response.stderr).contains("SYNTHETIC_MALFORMED_AGY_VAULT"));
    let status: StatusData = serde_json::from_value(envelope(response, 0).data.unwrap()).unwrap();
    assert!(valid_independent_overview(&status));
    let evidence = status.independent_providers.as_ref().unwrap();
    assert_eq!(evidence.codex.roster, ReadKnowledge::Known);
    assert_eq!(evidence.agy.roster, ReadKnowledge::Unknown);
    let rows = status.accounts.as_ref().unwrap();
    assert!(rows
        .iter()
        .any(|row| row.provider == AccountProvider::Codex && row.alias == "synthetic-codex-kept"));
    assert!(rows.iter().all(|row| row.provider != AccountProvider::Agy));

    let data: AccountsListData = serde_json::from_value(
        envelope(
            f.invoke(&["--json", "accounts", "list", "codex", "--disk-only"]),
            0,
        )
        .data
        .unwrap(),
    )
    .unwrap();
    assert!(data
        .accounts
        .iter()
        .any(|row| row.alias == "synthetic-codex-kept"));
    assert!(data
        .accounts
        .iter()
        .all(|row| row.provider == AccountProvider::Codex));
    assert_eq!(fs::read(slot.join("auth.json")).unwrap(), original);
    assert_eq!(fs::read(&vault).unwrap(), opaque);
    assert!(!canary.exists());
}

#[test]
fn recovery_inspect_is_provider_scoped_metadata_only_and_does_not_create_or_recover() {
    use acct_protocol::{
        valid_recovery_inspection, AccountProvider, RecoveryInspection, RecoverySourceKind,
        RecoveryState,
    };
    let f = Fixture::new();
    let canary = read_only_provider_canaries(&f);
    let inspect = |provider: &str| {
        let response = f.invoke(&["--json", "recovery", "inspect", provider]);
        assert!(!String::from_utf8_lossy(&response.stdout).contains("SYNTHETIC_OPAQUE_JOURNAL"));
        assert!(!String::from_utf8_lossy(&response.stderr).contains("SYNTHETIC_OPAQUE_JOURNAL"));
        let response = envelope(response, 0);
        assert_eq!(response.command, "recovery");
        let typed: RecoveryInspection = serde_json::from_value(response.data.unwrap()).unwrap();
        assert!(valid_recovery_inspection(&typed));
        typed
    };
    let clear = inspect("codex");
    assert_eq!(clear.provider, AccountProvider::Codex);
    assert!(clear
        .sources
        .iter()
        .all(|item| item.state == RecoveryState::Clear));
    assert!(!f.data.exists());
    assert!(!f.desktop.exists());

    fs::create_dir(&f.data).unwrap();
    let codex = f.data.join(if cfg!(windows) {
        "pending.dpapi"
    } else {
        "pending.json"
    });
    let agy = f.data.join("agy-transaction.json");
    let opaque = b"SYNTHETIC_OPAQUE_JOURNAL\xff";
    fs::write(&codex, opaque).unwrap();
    let observed = inspect("codex");
    let journal = observed
        .sources
        .iter()
        .find(|row| row.kind == RecoverySourceKind::TransactionJournal)
        .unwrap();
    assert_eq!(journal.state, RecoveryState::Pending);
    assert_eq!(journal.marker_count, Some(1));
    let other = inspect("agy");
    let other_journal = other
        .sources
        .iter()
        .find(|row| row.kind == RecoverySourceKind::TransactionJournal)
        .unwrap();
    assert_eq!(other_journal.state, RecoveryState::Clear);

    fs::write(&agy, opaque).unwrap();
    let isolated = f.data.join("agy-homes/fixture");
    fs::create_dir_all(&isolated).unwrap();
    for name in [".acct-run-pending", ".acct-handoff-pending"] {
        fs::write(isolated.join(name), opaque).unwrap();
    }
    let observed = inspect("agy");
    assert_eq!(observed.provider, AccountProvider::Agy);
    for kind in [
        RecoverySourceKind::TransactionJournal,
        RecoverySourceKind::IsolatedRun,
        RecoverySourceKind::IsolatedHandoff,
    ] {
        let item = observed
            .sources
            .iter()
            .find(|row| row.kind == kind)
            .unwrap();
        assert_eq!(item.state, RecoveryState::Pending);
        assert_eq!(item.marker_count, Some(1));
    }
    assert_eq!(fs::read(&codex).unwrap(), opaque);
    assert_eq!(fs::read(&agy).unwrap(), opaque);
    for name in [".acct-run-pending", ".acct-handoff-pending"] {
        assert_eq!(fs::read(isolated.join(name)).unwrap(), opaque);
    }
    assert!(!f.data.join("operation.lock").exists());
    assert!(!canary.exists());
}

#[test]
fn recovery_apply_rejects_unreviewed_or_malformed_generation_before_any_native_recovery() {
    use acct_protocol::{valid_recovery_inspection, RecoveryInspection};
    let f = Fixture::new();
    let canary = read_only_provider_canaries(&f);
    for provider in ["codex", "agy"] {
        let malformed = f.invoke(&[
            "--json",
            "recovery",
            "apply",
            provider,
            "../SYNTHETIC_REVIEW_CANARY",
        ]);
        assert!(!String::from_utf8_lossy(&malformed.stdout).contains("SYNTHETIC_REVIEW_CANARY"));
        assert!(!String::from_utf8_lossy(&malformed.stderr).contains("SYNTHETIC_REVIEW_CANARY"));
        let response = envelope(malformed, 2);
        assert_eq!(response.command, "recovery");
        assert!(response.data.is_none());
        assert!(!f.data.exists());
        assert!(!f.desktop.exists());
    }

    // Historical opaque journals without an owned native fence are advisory
    // evidence only. The new reviewed apply must never adopt them, even with
    // a well-formed but invented generation. The old manual command is not run.
    fs::create_dir(&f.data).unwrap();
    let codex = f.data.join(if cfg!(windows) {
        "pending.dpapi"
    } else {
        "pending.json"
    });
    let agy = f.data.join("agy-transaction.json");
    let opaque = b"SYNTHETIC_UNFENCED_JOURNAL\xff";
    fs::write(&codex, opaque).unwrap();
    fs::write(&agy, opaque).unwrap();
    let wrong = "c".repeat(64);
    for provider in ["codex", "agy"] {
        let observed = envelope(f.invoke(&["--json", "recovery", "inspect", provider]), 0);
        let inspection: RecoveryInspection =
            serde_json::from_value(observed.data.unwrap()).unwrap();
        assert!(valid_recovery_inspection(&inspection));
        assert!(inspection.review_binding.is_none());
        assert!(!inspection.can_review_shared_recovery());
        let human = f.invoke(&["recovery", "inspect", provider]);
        assert!(human.status.success());
        let visible = String::from_utf8_lossy(&human.stdout);
        assert!(visible.contains("No exact reviewed apply is available"));
        assert!(!visible.contains(&format!("recovery apply {provider} ")));

        let failure = f.invoke(&["--json", "recovery", "apply", provider, &wrong]);
        assert!(!String::from_utf8_lossy(&failure.stdout).contains("SYNTHETIC_UNFENCED_JOURNAL"));
        assert!(!String::from_utf8_lossy(&failure.stderr).contains("SYNTHETIC_UNFENCED_JOURNAL"));
        let response = envelope(failure, 3);
        assert_eq!(response.command, "recovery");
        assert!(response.data.is_none());
        assert_eq!(fs::read(&codex).unwrap(), opaque);
        assert_eq!(fs::read(&agy).unwrap(), opaque);
    }
    assert!(!f.desktop.join("auth.json").exists());
    assert!(!f.home.join(".gemini").exists());
    assert!(!canary.exists());
}

#[test]
fn batch_switch_separate_cli_processes_confirm_once_without_using_native_clients() {
    let f = Fixture::new();
    let first = f.slot("alpha", true);
    let second = f.slot("beta", true);
    let before = [&first, &second].map(|p| fs::read(p.join("auth.json")).unwrap());
    fs::create_dir_all(&f.data).unwrap();
    let default = f.data.join("headless-default.json");
    fs::write(&default, b"\"alpha\"").unwrap();
    let prep = envelope(
        f.invoke(&[
            "--json",
            "batch-switch",
            "prepare",
            "headless",
            "--from",
            "alpha",
            "--to",
            "beta",
        ]),
        0,
    )
    .data
    .unwrap();
    assert_eq!(prep["committed"], false);
    let id = prep["confirmation"].as_str().unwrap();
    assert!(acct_protocol::valid_batch_confirmation(id));
    assert_eq!(fs::read(&default).unwrap(), b"\"alpha\"");
    let apply = ["--json", "batch-switch", "commit", "--confirm", id];
    let result = envelope(f.invoke(&apply), 0).data.unwrap();
    assert_eq!(result["committed"], true);
    assert_eq!(result["binding"], prep["binding"]);
    envelope(f.invoke(&apply), 3);
    assert_eq!(
        serde_json::from_slice::<String>(&fs::read(default).unwrap()).unwrap(),
        "beta"
    );
    assert_eq!(
        before,
        [&first, &second].map(|p| fs::read(p.join("auth.json")).unwrap())
    );
}

#[test]
fn peer_enrollment_inspection_is_read_only_and_expected_scope_is_required() {
    use acct_peer::AgentEnrollmentInspection;
    let f = Fixture::new();
    let before = envelope(f.invoke(&["--json", "agent", "inspection"]), 0)
        .data
        .unwrap();
    let inactive: AgentEnrollmentInspection =
        serde_json::from_value(before["inspection"].clone()).unwrap();
    assert_eq!(inactive, AgentEnrollmentInspection::Uninitialized);
    let scope = before["scope_id"].as_str().unwrap();
    assert_eq!(scope.len(), 64);
    assert!(!f.data.exists());
    let wrong_scope = "0".repeat(64);
    assert!(!f
        .invoke(&[
            "--json",
            "agent",
            "init-exact",
            "--expect-scope",
            &wrong_scope
        ])
        .status
        .success());
    assert!(!f.data.exists(), "wrong scope must not create data root");
    envelope(
        f.invoke(&["--json", "agent", "init-exact", "--expect-scope", scope]),
        0,
    );

    let after = envelope(f.invoke(&["--json", "agent", "inspection"]), 0)
        .data
        .unwrap();
    assert_eq!(after["scope_id"], scope);
    assert_eq!(after["inspection"]["state"], "ready");
    envelope(
        f.invoke(&["--json", "host", "init", "--name", "Fixture host"]),
        0,
    );
    let host = envelope(f.invoke(&["--json", "host", "binding"]), 0)
        .data
        .unwrap();
    let h = &host["binding"];
    let id = after["inspection"]["device_id"].as_str().unwrap();
    let bad_scope = "f".repeat(64);
    let good_scope = host["scope_id"].as_str().unwrap();
    assert_ne!(good_scope, scope);
    let args_for = |selected| {
        vec![
            "--json",
            "host",
            "enrollment-inspect",
            id,
            "--expect-host-id",
            h["host_id"].as_str().unwrap(),
            "--expect-endpoint",
            h["endpoint"].as_str().unwrap(),
            "--expect-host-pin",
            h["host_fingerprint"].as_str().unwrap(),
            "--expect-scope",
            selected,
        ]
    };
    let observed = envelope(f.invoke(&args_for(good_scope)), 0).data.unwrap();
    assert_eq!(observed["scope_id"], good_scope);
    assert_eq!(observed["inspection"]["device_id"], id);
    assert_eq!(observed["inspection"]["state"]["state"], "absent");
    assert!(!f.invoke(&args_for(&bad_scope)).status.success());
    // A host registry is only local state in this test; no listener is started.
    assert!(!f
        .invoke(&[
            "--json",
            "agent",
            "enrollment-resume",
            "--stdin",
            "--expect-scope",
            &bad_scope
        ])
        .status
        .success());
    assert!(!f
        .invoke(&[
            "--json",
            "agent",
            "join-exact",
            "--stdin",
            "--expect-scope",
            &wrong_scope,
            "--expect-device-id",
            id
        ])
        .status
        .success());
    assert!(!f
        .invoke(&[
            "--json",
            "agent",
            "heartbeat-exact",
            "--expect-scope",
            &wrong_scope,
            "--expect-device-id",
            id,
            "--expect-host-id",
            h["host_id"].as_str().unwrap(),
            "--expect-endpoint",
            h["endpoint"].as_str().unwrap(),
            "--expect-host-pin",
            h["host_fingerprint"].as_str().unwrap(),
            "--expect-client-fingerprint",
            &wrong_scope
        ])
        .status
        .success());
    let after_again = envelope(f.invoke(&["--json", "agent", "inspection"]), 0)
        .data
        .unwrap();
    assert_eq!(after, after_again);
    let bad = f.invoke(&["host", "enrollment-inspect", "D2_PARSE_CANARY"]);
    assert!(!bad.status.success());
    assert!(!String::from_utf8_lossy(&bad.stderr).contains("D2_PARSE_CANARY"));
}

#[test]
fn agy_intent_cli_has_no_legacy_fallback_and_inspects_unknown_without_native_provider_access() {
    use acct_protocol::{
        valid_agy_switch_intent_inspection, AgySwitchIntentInspection, SwitchIntentState,
    };
    let f = Fixture::new();
    let id = "e".repeat(48);
    let result = envelope(
        f.invoke(&["--json", "switch-intent", "agy", "inspect", &id]),
        0,
    );
    let inspection: AgySwitchIntentInspection =
        serde_json::from_value(result.data.unwrap()).unwrap();
    assert!(valid_agy_switch_intent_inspection(&inspection));
    assert_eq!(inspection.confirmation, id);
    assert_eq!(inspection.state, SwitchIntentState::Unknown);
    assert!(
        !f.data.exists(),
        "inspecting an absent intent must not create its directory or launch a provider"
    );
    // These must fail in argument validation, before the native backend (including Credential Manager).
    let canary = "SYNTHETIC_AGY_PARSE_CANARY";
    for invalid in [
        vec!["prepare", "fixture", "--credential-id", canary],
        vec!["prepare", "fixture", "--unknown-flag", canary],
        vec!["commit", canary],
        vec!["inspect", canary],
    ] {
        for json in [true, false] {
            let mut args = Vec::new();
            if json {
                args.push("--json");
            }
            args.extend(["switch-intent", "agy"]);
            args.extend(invalid.iter().copied());
            let output = f.invoke(&args);
            assert_eq!(output.status.code(), Some(2));
            assert!(!String::from_utf8_lossy(&output.stdout).contains(canary));
            assert!(!String::from_utf8_lossy(&output.stderr).contains(canary));
            if json {
                assert_eq!(envelope(output, 2).command, "switch-intent");
            }
        }
    }
    assert!(!f.data.exists());
}

#[test]
fn switch_intent_cli_prepares_commits_inspects_and_never_replays_exact_headless_default() {
    use acct_protocol::{
        valid_switch_intent_inspection, valid_switch_intent_receipt, SwitchIntentInspection,
        SwitchIntentReceipt, SwitchIntentState, SwitchScope,
    };
    let f = Fixture::new();
    let first = f.slot("alpha", true);
    let second = f.slot("beta", true);
    let before = [&first, &second].map(|path| fs::read(path.join("auth.json")).unwrap());
    fs::create_dir_all(&f.data).unwrap();
    let default = f.data.join("headless-default.json");
    fs::write(&default, b"\"alpha\"").unwrap();
    // Only an initial, direct human prepare response may offer a commit
    // suffix. This preview is explicitly superseded by the JSON prepare below.
    let human_prepare = f.invoke(&[
        "switch-intent",
        "codex",
        "prepare",
        "beta",
        "--scope",
        "headless-default",
    ]);
    assert!(human_prepare.status.success());
    let text = String::from_utf8_lossy(&human_prepare.stdout);
    assert!(text.contains("same global --data-dir and --codex-home options used for preparation"));
    assert!(text.contains("switch-intent codex commit "));
    assert!(!text.contains("acct switch-intent codex commit"));

    let prepared = envelope(
        f.invoke(&[
            "--json",
            "switch-intent",
            "codex",
            "prepare",
            "beta",
            "--scope",
            "headless-default",
        ]),
        0,
    );
    assert_eq!(prepared.command, "switch-intent");
    let prepared: SwitchIntentReceipt = serde_json::from_value(prepared.data.unwrap()).unwrap();
    assert!(valid_switch_intent_receipt(&prepared));
    assert!(!prepared.committed);
    assert!(prepared.result.dry_run);
    assert_eq!(prepared.binding.request.scope, SwitchScope::HeadlessDefault);
    assert_eq!(prepared.binding.target.alias, "beta");
    let source = prepared.binding.current.as_ref().expect("existing default");
    assert_eq!(source.alias, "alpha");
    assert_ne!(prepared.binding.target.owner, source.owner);
    assert_eq!(
        PathBuf::from(&prepared.binding.target.home)
            .canonicalize()
            .unwrap(),
        second.canonicalize().unwrap(),
    );
    assert_eq!(fs::read(&default).unwrap(), b"\"alpha\"");

    let id = prepared.confirmation.as_str();
    let inspect = || {
        let response = envelope(
            f.invoke(&["--json", "switch-intent", "codex", "inspect", id]),
            0,
        );
        assert_eq!(response.command, "switch-intent");
        let inspection: SwitchIntentInspection =
            serde_json::from_value(response.data.unwrap()).unwrap();
        assert!(valid_switch_intent_inspection(&inspection));
        inspection
    };
    let observed = inspect();
    assert_eq!(observed.state, SwitchIntentState::Prepared);
    assert_eq!(observed.receipt.as_ref(), Some(&prepared));
    assert_eq!(fs::read(&default).unwrap(), b"\"alpha\"");
    let human = f.invoke(&["switch-intent", "codex", "inspect", id]);
    assert!(human.status.success());
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("An earlier commit could still be in flight"));
    assert!(!text.contains(&format!("switch-intent codex commit {id}")));

    let apply = ["--json", "switch-intent", "codex", "commit", id];
    let committed = envelope(f.invoke(&apply), 0);
    assert_eq!(committed.command, "switch-intent");
    let committed: SwitchIntentReceipt = serde_json::from_value(committed.data.unwrap()).unwrap();
    assert!(valid_switch_intent_receipt(&committed));
    assert!(committed.committed);
    assert_eq!(committed.confirmation, prepared.confirmation);
    assert_eq!(committed.binding, prepared.binding);
    assert!(!committed.result.dry_run);
    let observed = inspect();
    assert_eq!(observed.state, SwitchIntentState::Committed);
    assert_eq!(observed.receipt.as_ref(), Some(&committed));
    let committed_default = fs::read(&default).unwrap();
    assert_eq!(
        serde_json::from_slice::<String>(&committed_default).unwrap(),
        "beta"
    );
    envelope(f.invoke(&apply), 3);
    assert_eq!(fs::read(&default).unwrap(), committed_default);
    assert_eq!(inspect().receipt.as_ref(), Some(&committed));
    assert_eq!(
        before,
        [&first, &second].map(|path| fs::read(path.join("auth.json")).unwrap())
    );

    // Reading the outcome must not be presented as permission to replay.
    let human = f.invoke(&["switch-intent", "codex", "inspect", id]);
    assert!(human.status.success());
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("confirmed this intent"));
    assert!(text.contains("Do not submit it again"));
    assert!(!text.contains("switch-intent codex commit"));
}

#[test]
fn switch_intent_cli_rejects_changed_target_and_unknown_or_malformed_ids_without_replaying() {
    use acct_protocol::{
        valid_switch_intent_inspection, SwitchIntentInspection, SwitchIntentReceipt,
        SwitchIntentState,
    };
    let f = Fixture::new();
    let source = f.slot("alpha", true);
    let target = f.slot("beta", true);
    let original = fs::read(source.join("auth.json")).unwrap();
    fs::create_dir_all(&f.data).unwrap();
    let default = f.data.join("headless-default.json");
    fs::write(&default, b"\"alpha\"").unwrap();
    let prepared: SwitchIntentReceipt = serde_json::from_value(
        envelope(
            f.invoke(&[
                "--json",
                "switch-intent",
                "codex",
                "prepare",
                "beta",
                "--scope",
                "headless-default",
            ]),
            0,
        )
        .data
        .unwrap(),
    )
    .unwrap();
    let id = prepared.confirmation.as_str();

    // A preparation reference cannot be used through an unrelated store.
    let foreign = Fixture::new();
    let response = envelope(
        foreign.invoke(&["--json", "switch-intent", "codex", "inspect", id]),
        0,
    );
    let unknown: SwitchIntentInspection = serde_json::from_value(response.data.unwrap()).unwrap();
    assert!(valid_switch_intent_inspection(&unknown));
    assert_eq!(unknown.state, SwitchIntentState::Unknown);
    assert!(unknown.receipt.is_none());
    envelope(
        foreign.invoke(&["--json", "switch-intent", "codex", "commit", id]),
        3,
    );
    assert!(!foreign.data.join("headless-default.json").exists());

    // Same alias and physical directory, but a different saved owner.
    write_auth(&target, "synthetic-replacement");
    let replaced = fs::read(target.join("auth.json")).unwrap();
    let apply = ["--json", "switch-intent", "codex", "commit", id];
    envelope(f.invoke(&apply), 3);
    let response = envelope(
        f.invoke(&["--json", "switch-intent", "codex", "inspect", id]),
        0,
    );
    let consumed: SwitchIntentInspection = serde_json::from_value(response.data.unwrap()).unwrap();
    assert!(valid_switch_intent_inspection(&consumed));
    assert_eq!(consumed.state, SwitchIntentState::Consumed);
    assert!(consumed.receipt.is_none());
    envelope(f.invoke(&apply), 3);

    for action in ["commit", "inspect"] {
        let malformed = f.invoke(&[
            "--json",
            "switch-intent",
            "codex",
            action,
            "../SYNTHETIC_INTENT_CANARY",
        ]);
        assert!(!String::from_utf8_lossy(&malformed.stdout).contains("SYNTHETIC_INTENT_CANARY"));
        assert!(!String::from_utf8_lossy(&malformed.stderr).contains("SYNTHETIC_INTENT_CANARY"));
        let error = envelope(malformed, 2);
        assert_eq!(error.command, "switch-intent");
        assert!(error.data.is_none());
    }
    assert_eq!(fs::read(&default).unwrap(), b"\"alpha\"");
    assert_eq!(fs::read(source.join("auth.json")).unwrap(), original);
    assert_eq!(fs::read(target.join("auth.json")).unwrap(), replaced);
}

#[test]
fn bound_new_shared_login_uses_fake_native_stage_and_leaves_current_login_unchanged() {
    let f = Fixture::new();
    write_auth(&f.desktop, "alpha");
    let source = f._root.path().join("fake-generated-auth");
    write_auth(&source, "beta");
    let native = f.script(
        "codex",
        &format!(
            "@copy /Y \"{}\" \"%CODEX_HOME%\\auth.json\" >nul\n@exit /b 0\n",
            source.join("auth.json").display()
        ),
        &format!(
            "/bin/cp '{}' \"$CODEX_HOME/auth.json\"\n",
            source.join("auth.json").display()
        ),
    );
    let active = fs::read(f.desktop.join("auth.json")).unwrap();
    let args = [
        "--json",
        "accounts",
        "login",
        "codex",
        "Beta",
        "--scope",
        "desktop",
        "--expect-new",
    ];
    let receipt = envelope(f.invoke(&args), 0).data.unwrap();
    assert_eq!(
        receipt["login_identity"],
        acct_core::codex::identity::owner_sha256("user-beta", "account-beta")
    );
    assert_eq!(fs::read(f.desktop.join("auth.json")).unwrap(), active);
    assert!(native.exists());
    envelope(f.invoke(&args), 3);
    let listing = envelope(f.invoke(&["--json", "accounts", "list", "codex"]), 0)
        .data
        .unwrap();
    assert!(listing["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["alias"] == "Beta"
            && r["active"] == false
            && r["reauth_identity"] == receipt["login_identity"]));
    assert_eq!(fs::read(f.desktop.join("auth.json")).unwrap(), active);
}

fn rollout(home: &Path) {
    let sessions = home.join("sessions");
    fs::create_dir_all(&sessions).unwrap();
    fs::write(
        sessions.join("rollout-test.jsonl"),
        json!({
            "type":"event_msg","timestamp":"2026-12-10T00:00:00Z",
            "payload":{"type":"token_count","rate_limits":{
                "primary":{"used_percent":18,"window_minutes":300},
                "secondary":{"used_percent":36,"window_minutes":10080}
            }}
        })
        .to_string(),
    )
    .unwrap();
}

#[cfg(unix)]
#[test]
fn status_and_doctor_use_isolated_overrides_and_report_pending() {
    let fixture = Fixture::new();
    for args in [["status", "--json"], ["--json", "status"]] {
        let output = fixture.invoke(&args);
        assert!(output.stderr.is_empty());
        let status = envelope(output, 0);
        assert_eq!(status.command, "status");
        let data = status.data.unwrap();
        assert!(data["providers"]["codex"]["active"].is_null());
        assert_eq!(data["providers"]["codex"]["headless_slots"], json!([]));
        assert!(!fixture.desktop.exists() && !fixture.data.exists());
    }
    write_auth(&fixture.desktop, "desktop");
    envelope(
        fixture.invoke(&["accounts", "save", "codex", "primary", "--json"]),
        0,
    );
    fixture.slot("config-only", false);
    fs::write(fixture.data.join("pending.json"), "fixture marker").unwrap();
    let output = fixture.invoke(&["status", "--json", "-v"]);
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).trim(),
        "acct: status"
    );
    let data = envelope(output, 0).data.unwrap();
    assert_eq!(data["providers"]["codex"]["active"], "primary");
    assert_eq!(
        data["providers"]["codex"]["headless_slots"][0]["alias"],
        "config-only"
    );
    assert_eq!(data["recovery_required"], true);
    assert_eq!(data["pending_transactions"][0]["id"], "pending.json");

    let data = envelope(fixture.invoke(&["doctor", "--json"]), 0)
        .data
        .unwrap();
    let checks = data["checks"].as_array().unwrap();
    for (kind, status) in [
        ("headless_codex_config", "pass"),
        ("desktop_sqlite_schema", "skipped"),
        ("pending_transactions", "fail"),
    ] {
        assert!(checks
            .iter()
            .any(|check| check["check"] == kind && check["status"] == status));
    }
}

#[test]
fn accounts_and_dry_run_respect_provider_boundaries() {
    let fixture = Fixture::new();
    fixture.slot("work", true);
    let data = envelope(fixture.invoke(&["accounts", "list", "codex", "--json"]), 0)
        .data
        .unwrap();
    assert_eq!(data["accounts"][0]["alias"], "work");
    let data = envelope(
        fixture.invoke(&["accounts", "verify", "codex", "work", "--json"]),
        0,
    )
    .data
    .unwrap();
    assert_eq!(data["verified"], true);
    let output = fixture.invoke(&[
        "switch",
        "codex",
        "work",
        "--scope",
        "headless-default",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(envelope(output, 0).data.unwrap()["dry_run"], true);
    assert!(!fixture.data.join("headless-default.json").exists());
    envelope(
        fixture.invoke(&[
            "switch",
            "codex",
            "work",
            "--scope",
            "headless-default",
            "--json",
        ]),
        0,
    );
    envelope(
        fixture.invoke(&["accounts", "rename", "codex", "work", "renamed", "--json"]),
        0,
    );
    let data = envelope(fixture.invoke(&["accounts", "list", "codex", "--json"]), 0)
        .data
        .unwrap();
    assert_eq!(data["accounts"][0]["alias"], "renamed");
    assert_eq!(data["accounts"][0]["active"], true);
    envelope(
        fixture.invoke(&["accounts", "remove", "codex", "renamed", "--json"]),
        0,
    );
    assert!(!fixture.data.join("headless-default.json").exists());
    let native_pending = if cfg!(windows) {
        "pending.dpapi"
    } else {
        "pending.json"
    };
    fs::write(fixture.data.join(native_pending), "pending").unwrap();
    let error = envelope(
        fixture.invoke(&["switch", "codex", "renamed", "--dry-run", "--json"]),
        3,
    )
    .error
    .unwrap();
    assert_eq!(error.code, "RECOVERY_REQUIRED");
}

#[test]
fn codex_grant_audit_reads_private_challenge_and_never_exports_a_grant() {
    let fixture = Fixture::new();
    let alpha = fixture.slot("alpha", true);
    let beta = fixture.slot("beta", true);
    // Copy an explicitly synthetic fixture so the equality proof must match.
    fs::copy(alpha.join("auth.json"), beta.join("auth.json")).unwrap();
    let request = |challenge: &str| {
        let mut child = fixture
            .executable()
            .args(["--json", "accounts", "audit-codex-grants"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{challenge}").unwrap();
        let output = child.wait_with_output().unwrap();
        let result = envelope(output, 0).data.unwrap();
        let slots = result["slots"].as_array().unwrap();
        (
            slots.iter().find(|r| r["alias"] == "alpha").unwrap()["proof"]
                .as_str()
                .unwrap()
                .to_owned(),
            slots.iter().find(|r| r["alias"] == "beta").unwrap()["proof"]
                .as_str()
                .unwrap()
                .to_owned(),
            result,
        )
    };
    let (a, b, value) = request(&"12".repeat(32));
    assert_eq!(a, b);
    assert_eq!(a.len(), 64);
    assert!(!value.to_string().contains("fixture-refresh"));
    let (other, _, _) = request(&"34".repeat(32));
    assert_ne!(a, other);
    assert!(
        !fixture.data.exists(),
        "audit must not create the data directory"
    );
}

#[test]
fn accounts_scope_disambiguates_same_named_desktop_and_headless_slots() {
    let fixture = Fixture::new();
    // 同名槽位：桌面槽位来自当前桌面凭据，无头槽位来自 ~/.codex-accounts。
    write_auth(&fixture.desktop, "shared");
    envelope(
        fixture.invoke(&["accounts", "save", "codex", "shared", "--json"]),
        0,
    );
    let isolated = fixture.slot("shared", false);
    write_auth(&isolated, "shared-isolated");

    let scoped = |args: &[&str]| envelope(fixture.invoke(args), 0).data.unwrap();
    for scope in ["desktop", "headless"] {
        let data = scoped(&[
            "accounts", "verify", "codex", "shared", "--scope", scope, "--json",
        ]);
        assert_eq!(data["action"], "verify");
        assert_eq!(data["scope"], scope);
        assert_eq!(data["verified"], true);
    }
    // 未指定 --scope 时保留原有行为：优先命中无头槽位。
    assert_eq!(
        scoped(&["accounts", "verify", "codex", "shared", "--json"])["scope"],
        "headless"
    );

    // rename --scope desktop 只改桌面槽位，无头槽位保持原名。
    let renamed = scoped(&[
        "accounts",
        "rename",
        "codex",
        "shared",
        "desktop-only",
        "--scope",
        "desktop",
        "--json",
    ]);
    assert_eq!(renamed["scope"], "desktop");
    assert_eq!(renamed["previous_alias"], "shared");
    assert_eq!(renamed["alias"], "desktop-only");
    let listed = scoped(&["accounts", "list", "codex", "--json"]);
    let aliases = listed["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|account| {
            (
                account["alias"].as_str().unwrap().to_owned(),
                account["scope"].as_str().unwrap().to_owned(),
            )
        })
        .collect::<Vec<_>>();
    assert!(
        aliases.contains(&("desktop-only".into(), "desktop".into())),
        "{aliases:?}"
    );
    assert!(
        aliases.contains(&("shared".into(), "headless".into())),
        "{aliases:?}"
    );

    // remove --scope headless 只删无头槽位，桌面槽位仍可校验。
    let removed = scoped(&[
        "accounts", "remove", "codex", "shared", "--scope", "headless", "--json",
    ]);
    assert_eq!(removed["scope"], "headless");
    envelope(
        fixture.invoke(&[
            "accounts",
            "verify",
            "codex",
            "desktop-only",
            "--scope",
            "desktop",
            "--json",
        ]),
        0,
    );
    let error = envelope(
        fixture.invoke(&[
            "accounts", "verify", "codex", "shared", "--scope", "headless", "--json",
        ]),
        1,
    )
    .error
    .unwrap();
    assert_eq!(error.code, "IO_ERROR", "无头槽位的凭据已删除");

    // 不存在的别名仍按原有缺省逻辑报错，而不是静默命中另一侧。
    let error = envelope(
        fixture.invoke(&["accounts", "remove", "codex", "ghost", "--json"]),
        2,
    )
    .error
    .unwrap();
    assert_eq!(error.code, "INVALID_ARGS");
}

#[test]
fn agy_accounts_import_rename_and_remove() {
    let fixture = Fixture::new();
    let (import, _) = fixture.import_agy_token("work");
    assert_eq!(import["action"], "import");
    assert_eq!(import["provider"], "agy");
    assert_eq!(import["alias"], "work");

    let tools = fixture._root.path().join("antigravity-tools");
    fs::create_dir_all(tools.join("accounts")).unwrap();
    fs::write(
        tools.join("accounts.json"),
        r#"{"accounts":[{"id":"tools-personal","name":"personal"}]}"#,
    )
    .unwrap();
    fs::write(
        tools.join("accounts/tools-personal.json"),
        r#"{"email":"personal@example.test","sub":"fixture-personal","token":{"refresh_token":"fixture-tools-refresh","expiry_timestamp":1900000000}}"#,
    )
    .unwrap();
    let output = fixture
        .executable()
        .args(["accounts", "import", "agy"])
        .arg(tools)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(envelope(output, 0).data.unwrap()["alias"], "personal");

    let export = fixture._root.path().join("tools-export.json");
    fs::write(
        &export,
        r#"[{"email":"export@example.test","refresh_token":"synthetic-cli-refresh"}]"#,
    )
    .unwrap();
    let output = fixture
        .executable()
        .args(["accounts", "import", "agy"])
        .arg(export)
        .args(["--alias", "tools-export", "--json"])
        .output()
        .unwrap();
    assert_eq!(envelope(output, 0).data.unwrap()["alias"], "tools-export");

    let renamed = envelope(
        fixture.invoke(&["accounts", "rename", "agy", "work", "office", "--json"]),
        0,
    )
    .data
    .unwrap();
    assert_eq!(renamed["alias"], "office");
    assert_eq!(renamed["previous_alias"], "work");
    let removed = envelope(
        fixture.invoke(&["accounts", "remove", "agy", "office", "--json"]),
        0,
    )
    .data
    .unwrap();
    assert_eq!(removed["action"], "remove");
    assert_eq!(removed["alias"], "office");
    assert_eq!(
        envelope(
            fixture.invoke(&["accounts", "rename", "agy", "office", "work", "--json"]),
            2,
        )
        .error
        .unwrap()
        .code,
        "INVALID_ARGS"
    );
}

#[test]
fn agy_switch_dry_run_blocks_on_pending_transaction_without_changing_credentials() {
    let fixture = Fixture::new();
    fixture.import_agy_token("work");
    let vault = fixture.data.join(if cfg!(windows) {
        "agy-vault.dpapi"
    } else {
        "agy-vault.json"
    });
    let original = fs::read(&vault).unwrap();
    let journal = fixture.data.join("agy-transaction.json");
    let pending = b"fixture pending transaction";
    fs::write(&journal, pending).unwrap();
    let error = envelope(
        fixture.invoke(&[
            "switch",
            "agy",
            "work",
            "--dry-run",
            "--force-stop-external",
            "--json",
        ]),
        3,
    )
    .error
    .unwrap();
    assert_eq!(error.code, "RECOVERY_REQUIRED");
    assert_eq!(fs::read(vault).unwrap(), original);
    assert!(!fixture.home.join(".gemini").exists());
    assert_eq!(fs::read(journal).unwrap(), pending);
    assert!(!fixture.data.join("verify").exists());
}

#[test]
fn agy_recovery_status_and_doctor_report_transaction_state() {
    let fixture = Fixture::new();
    let clean = envelope(fixture.invoke(&["recover", "agy", "--json"]), 0)
        .data
        .unwrap();
    assert_eq!(clean["provider"], "agy");
    assert_eq!(clean["recovered"], false);
    assert_eq!(clean["status"], "clean");
    assert_eq!(
        envelope(fixture.invoke(&["recover", "--json"]), 0)
            .data
            .unwrap()["provider"],
        "codex"
    );

    let (other_platform, other_codex_journal) = if cfg!(windows) {
        ("linux", "pending.json")
    } else {
        ("windows", "pending.dpapi")
    };
    fs::write(
        fixture.data.join("agy-transaction.json"),
        json!({
            "version": 1,
            "platform": other_platform,
            "phase": "writing",
            "recovery_required": true,
            "payload_b64": "unused fixture payload"
        })
        .to_string(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        let status = envelope(fixture.invoke(&["status", "--json"]), 0)
            .data
            .unwrap();
        assert_eq!(status["recovery_required"], true);
        assert_eq!(
            status["pending_transactions"],
            json!([{ "provider": "agy", "id": "agy-transaction.json", "stage": "writing" }])
        );
        let doctor = envelope(fixture.invoke(&["doctor", "--json"]), 0)
            .data
            .unwrap();
        let pending = doctor["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["check"] == "pending_transactions")
            .unwrap();
        assert_eq!(pending["status"], "fail");
        assert!(pending["message"]
            .as_str()
            .unwrap()
            .contains("agy-transaction.json"));
    }

    let recover = || {
        envelope(fixture.invoke(&["recover", "--json"]), 3)
            .error
            .unwrap()
    };
    let error = recover();
    assert_eq!(error.code, "RECOVERY_REQUIRED");
    assert!(error.message.contains("AGY transaction"));
    fs::write(fixture.data.join(other_codex_journal), "fixture marker").unwrap();
    let error = recover();
    assert_eq!(error.code, "RECOVERY_REQUIRED");
    assert!(error
        .message
        .contains("different platform's journal format"));
}

#[cfg(unix)]
#[test]
fn agy_service_reports_systemd_status_and_logs() {
    let fixture = Fixture::new();
    fixture.script(
        "systemctl",
        "",
        "test \"$1 $2 $3\" = '--user show antigravity-cli-daemon.service' || exit 1\n\
         printf '%s\\n' 'LoadState=loaded' 'ActiveState=inactive' 'SubState=dead' 'MainPID=0'\n",
    );
    fixture.script(
        "journalctl",
        "",
        "test \"$1 $2 $3 $4 $5\" = '--user -u antigravity-cli-daemon.service -n 20' || exit 1\n\
         printf '%s\\n' 'fixture log line'\n",
    );
    let status = envelope(fixture.invoke(&["service", "agy", "status", "--json"]), 0)
        .data
        .unwrap();
    assert_eq!(status["service"]["name"], "antigravity-cli-daemon.service");
    assert_eq!(status["service"]["running"], false);
    assert_eq!(status["details"]["systemd"]["active_state"], "inactive");

    let logs = envelope(
        fixture.invoke(&["service", "agy", "logs", "--lines", "20", "--json"]),
        0,
    )
    .data
    .unwrap();
    assert_eq!(logs["action"], "logs");
    assert_eq!(logs["logs"], json!(["fixture log line"]));
    let output = fixture.invoke(&["service", "agy", "logs", "--lines", "20"]);
    assert!(output.status.success());
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .any(|line| line == "fixture log line"));
}

#[cfg(windows)]
#[test]
fn agy_service_rejects_systemd_actions_on_windows() {
    let fixture = Fixture::new();
    for action in ["logs", "start"] {
        let error = envelope(fixture.invoke(&["service", "agy", action, "--json"]), 2)
            .error
            .unwrap();
        assert_eq!(error.code, "INVALID_ARGS");
        assert!(error.message.contains("acct service agy status"));
    }
}

#[test]
fn service_agy_exposes_enable_linger_in_help() {
    let fixture = Fixture::new();
    let help = fixture.invoke(&["service", "agy", "--help"]);
    assert!(help.status.success());
    assert!(String::from_utf8(help.stdout)
        .unwrap()
        .contains("enable-linger"));
}

#[cfg(windows)]
#[test]
fn service_agy_rejects_enable_linger_on_windows() {
    let fixture = Fixture::new();
    let error = envelope(
        fixture.invoke(&["service", "agy", "enable-linger", "--json"]),
        1,
    )
    .error
    .unwrap();
    assert_eq!(error.code, "NOT_IMPLEMENTED");
    assert!(error.message.contains("Linger"));
}

#[cfg(unix)]
#[test]
fn service_agy_enable_linger_reports_and_prints_linger_state() {
    let fixture = Fixture::new();
    fs::create_dir_all(&fixture.data).unwrap();
    fixture.script(
        "systemctl",
        "",
        "test \"$1 $2 $3\" = '--user show antigravity-cli-daemon.service' || exit 1\n\
         printf '%s\\n' 'LoadState=loaded' 'ActiveState=inactive' 'SubState=dead' 'MainPID=0'\n",
    );
    fixture.script(
        "id",
        "",
        "test \"$1\" = -un || exit 1\nprintf '%s\\n' effective-user\n",
    );
    fixture.script(
        "loginctl",
        "",
        "test \"$2\" = effective-user || exit 1\n\
         if [ \"$1\" = enable-linger ]; then exit 0; fi\n\
         if [ \"$1\" = show-user ]; then echo yes; exit 0; fi\n\
         exit 1\n",
    );
    let invoke = |args: &[&str]| {
        fixture
            .executable()
            .env("USER", "wrong-user")
            .env("LOGNAME", "wrong-login")
            .args(args)
            .output()
            .unwrap()
    };
    let data = envelope(invoke(&["service", "agy", "enable-linger", "--json"]), 0)
        .data
        .unwrap();
    assert_eq!(data["action"], "enable_linger");
    assert_eq!(data["details"]["linger_enabled"], true);
    let output = invoke(&["service", "agy", "enable-linger"]);
    assert!(output.status.success());
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .contains("Linger: enabled"));
}

// Windows can expose a running Codex process whose handle the test principal
// may not inspect. The production inventory must fail closed for that exact
// permission error, never pretend the inaccessible process is absent.
fn codex_process_access_denied(message: &str) -> bool {
    cfg!(windows)
        && message
            .strip_prefix("Could not inspect Codex process PID ")
            .and_then(|rest| rest.split_once(": "))
            .is_some_and(|(pid, error)| {
                pid.parse::<u32>().is_ok_and(|pid| pid > 0) && error.ends_with(" (os error 5)")
            })
}

#[test]
fn service_codex_status_reports_processes_and_source_owners() {
    let fixture = Fixture::new();
    let output = fixture.invoke(&["service", "codex", "status", "--json"]);
    if output.status.code() == Some(3) {
        let response = envelope(output, 3);
        let error = response.error.unwrap();
        assert_eq!(error.code, "PREFLIGHT_BLOCKED");
        assert!(codex_process_access_denied(&error.message), "{error:?}");
        assert!(error.details.is_none());
        assert!(response.data.is_none());
    } else {
        let data = envelope(output, 0).data.unwrap();
        assert_eq!(data["action"], "status");
        assert_eq!(data["service"]["name"], "codex");
        assert!(data["details"]["pids"].is_array());
        assert!(data["details"]["sources"].is_array());
    }
    // The process may exit between calls. Validate either exact outcome of
    // this second observation independently; other failures remain failures.
    let output = fixture.invoke(&["service", "codex", "status"]);
    if output.status.code() == Some(3) {
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr
                .trim()
                .strip_prefix("PREFLIGHT_BLOCKED: ")
                .is_some_and(codex_process_access_denied),
            "{stderr}"
        );
    } else {
        assert!(output.status.success());
    }
}

#[test]
fn quota_preserves_partial_results_and_validates_arguments() {
    let fixture = Fixture::new();
    rollout(&fixture.slot("good", true));
    fixture.slot("empty", false);
    write_auth(&fixture.desktop, "desktop");
    rollout(&fixture.desktop);
    let output = fixture.invoke(&[
        "quota",
        "codex",
        "--scope",
        "headless",
        "--offline",
        "--json",
    ]);
    let report = envelope(output, 5);
    assert_eq!(report.error.unwrap().code, "PARTIAL_FAILURE");
    let data = report.data.unwrap();
    assert_eq!(data["codex"][0]["alias"], "empty");
    assert_eq!(data["codex"][0]["source"], "rollout_cache");
    assert!(data["codex"][0]["snapshot_at"].is_null());
    assert!(data["codex"][0]["fallback_reason"].is_string());
    assert_eq!(data["codex"][0]["error"]["code"], "COMMAND_FAILED");
    assert_eq!(data["codex"][1]["alias"], "good");
    assert_eq!(data["codex"][1]["windows"]["5h"]["remaining_pct"], 82.0);
    assert_eq!(data["codex"][1]["source"], "rollout_cache");

    let report = envelope(
        fixture.invoke(&[
            "quota",
            "codex",
            "--offline",
            "--account",
            "desktop",
            "--json",
        ]),
        0,
    );
    assert_eq!(report.data.unwrap()["codex"][0]["scope"], "desktop");
    let report = envelope(
        fixture.invoke(&["quota", "all", "--offline", "--account", "good", "--json"]),
        5,
    );
    let data = report.data.unwrap();
    assert_eq!(data["codex"][0]["alias"], "good");
    assert_eq!(data["agy"][0]["alias"], "active");
    assert_eq!(data["agy"][0]["active"], true);
    // Offline, no current native credential exists; the implementation must
    // not invoke a provider or claim its executable is missing.
    assert_eq!(data["agy"][0]["error"]["code"], "CREDENTIAL_INVALID");
    assert!(data["agy"][0]["error"]["message"]
        .as_str()
        .unwrap()
        .contains("No active AGY credentials"));
    assert!(data["magpie"]["error"].is_object());
    let report = envelope(
        fixture.invoke(&[
            "quota",
            "codex",
            "--offline",
            "--account",
            "unknown",
            "--json",
        ]),
        2,
    );
    assert_eq!(report.error.unwrap().code, "INVALID_ARGS");

    for args in [
        ["quota", "nonexistent", "--json"],
        ["quota", "--unexpected", "--json"],
    ] {
        assert_eq!(
            envelope(fixture.invoke(&args), 2).error.unwrap().code,
            "INVALID_ARGS"
        );
    }
    let output = fixture.invoke(&["invalid-command"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}

#[cfg(unix)]
#[test]
fn agy_quota_filters_inactive_slots_only_for_the_agy_target() {
    let fixture = Fixture::new();
    let (_, source) = fixture.import_agy_token("work");
    fixture.import_agy_token("personal");
    fixture.import_agy_token("other");
    let live = fixture.home.join(".gemini/antigravity-cli");
    fs::create_dir_all(&live).unwrap();
    fs::copy(source, live.join(AGY_TOKEN_FILE)).unwrap();

    let status = envelope(fixture.invoke(&["status", "--json"]), 0)
        .data
        .unwrap();
    assert_eq!(status["providers"]["agy"]["active"], "work");

    fixture.script(
        "agy",
        "",
        "if [ \"$1\" = '--version' ]; then echo 1.5.27; else echo '{\"status\":\"SUCCESS\",\"command\":{\"data\":{\"groups\":[{\"buckets\":[{\"id\":\"gemini-5h\",\"remaining_fraction\":0.5}]}]}}}'; fi\n",
    );
    let filtered = envelope(
        fixture.invoke(&["quota", "agy", "--account", "personal", "--json"]),
        5,
    )
    .data
    .unwrap();
    let entries = filtered["agy"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["alias"], "work");
    assert_eq!(entries[0]["active"], true);
    assert_eq!(
        entries[0]["error"]["details"]["reason"],
        "shared_login_quota_unsafe"
    );
    assert_eq!(entries[1]["alias"], "personal");
    assert_eq!(entries[1]["active"], false);

    rollout(&fixture.slot("codex-work", true));
    let all = envelope(
        fixture.invoke(&[
            "quota",
            "all",
            "--offline",
            "--account",
            "codex-work",
            "--json",
        ]),
        5,
    )
    .data
    .unwrap();
    let entries = all["agy"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    assert!(entries.iter().any(|entry| entry["alias"] == "other"));
    assert_eq!(
        entries[0]["error"]["details"]["reason"],
        "shared_login_quota_unsafe"
    );
    assert!(entries[1..].iter().all(|entry| entry["error"].is_null()));

    fixture.script(
        "agy",
        "",
        "if [ \"$1\" = '--version' ]; then echo 1.5.27; else echo invalid_grant >&2; exit 1; fi\n",
    );
    let rejected = envelope(fixture.invoke(&["quota", "agy", "--json"]), 4);
    assert_eq!(rejected.error.unwrap().code, "CREDENTIAL_INVALID");
}

#[test]
fn agy_account_action_urls_are_kept_intact_or_omitted() {
    for (url, expected) in [
        (
            "https://accounts.google.com/appeal?hl=en&source=%2Fdesktop#next",
            true,
        ),
        (
            "https://accounts.google.com/appeal?%2573essionId=fixture-secret",
            false,
        ),
    ] {
        let fresh = || {
            let fixture = Fixture::new();
            fixture.import_agy_token("work");
            fixture.script(
                "agy",
                "@echo off\nif \"%~1\"==\"--version\" (echo 1.6.0& exit /b 0)\n>&2 type \"%~dp0provider-error.txt\"\nexit /b 1\n",
                "if [ \"$1\" = '--version' ]; then echo 1.5.27; exit; fi\n/bin/cat \"${0%/*}/provider-error.txt\" >&2\nexit 1\n",
            );
            fs::write(
                fixture.bin.join("provider-error.txt"),
                format!("invalid_grant. Visit {url}\n"),
            )
            .unwrap();
            fixture
        };
        let fixture = fresh();
        let verify = envelope(
            fixture.invoke(&["accounts", "verify", "agy", "work", "--json"]),
            0,
        )
        .data
        .unwrap();
        assert_eq!(verify["verified"], false);
        let repeat = envelope(
            fixture.invoke(&["quota", "agy", "--direct", "--account", "work", "--json"]),
            3,
        );
        assert_eq!(repeat.error.unwrap().code, "RECOVERY_REQUIRED");
        // A distinct grant tests quota's own challenge handling instead of
        // retrying the previous uncertain provider call.
        let fixture = fresh();
        let quota = fixture.invoke(&["quota", "agy", "--direct", "--account", "work", "--json"]);
        assert!(!String::from_utf8_lossy(&quota.stdout).contains("fixture-secret"));
        let quota = envelope(quota, 3);
        assert_eq!(quota.error.as_ref().unwrap().code, "PREFLIGHT_BLOCKED");
        let top_level = quota.error.unwrap().details.unwrap();
        let data = quota.data.unwrap();
        let nested = &data["agy"][0]["error"]["details"];
        for entry in [&verify, &top_level, nested] {
            if expected {
                assert_eq!(entry["action_url"], url);
            } else {
                assert!(entry.get("action_url").is_none());
            }
        }
        assert_eq!(top_level["reason"], "action_required");
        assert_eq!(nested["reason"], "action_required");
    }
}

// Exercise the installed CLI path, not just clap parsing or the core API.
// The plain command takes the OS-principal maintenance gate before rejecting
// non-terminal streams. Run this integration test on the dedicated CI/test
// principal; a temporary HOME alone does not isolate that coordination gate.
fn rejected_device_auth(scope: &str, json: bool) {
    let fixture = Fixture::new();
    let sentinel = fixture._root.path().join("device-auth-provider-invoked");
    let code = "fixture-device-code-DO-NOT-EMIT";
    fixture.script(
        "codex",
        "@echo off\necho unexpected>\"%ACCT_FIXTURE_SENTINEL%\"\necho fixture-device-code-DO-NOT-EMIT\nexit /b 91\n",
        "printf unexpected > \"$ACCT_FIXTURE_SENTINEL\"\nprintf 'fixture-device-code-DO-NOT-EMIT\\n'\nexit 91\n",
    );
    let mut command = fixture.executable();
    command
        .env("CODEX_HOME", &fixture.desktop)
        .env("XDG_CONFIG_HOME", fixture.home.join(".config"))
        .env("XDG_DATA_HOME", fixture.home.join(".local/share"))
        .env("ACCT_FIXTURE_SENTINEL", &sentinel)
        .env_remove("OPENAI_API_KEY")
        .env_remove("CODEX_API_KEY")
        .args([
            "accounts",
            "login",
            "codex",
            "fixture",
            "--scope",
            scope,
            "--codex-device-auth",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if json {
        command.arg("--json");
    }
    let output = command.output().unwrap();
    assert!(!String::from_utf8_lossy(&output.stdout).contains(code));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(code));
    assert!(!sentinel.exists(), "native provider was invoked");
    assert!(!fixture.desktop.exists(), "created a shared login home");
    assert!(!fixture.data.exists(), "created account data");
    assert_eq!(fs::read_dir(&fixture.home).unwrap().count(), 0);
    // Includes temporary shared/headless login stages even if outside HOME.
    let mut entries: Vec<_> = fs::read_dir(fixture._root.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    entries.sort();
    assert_eq!(entries, ["bin", "user"]);
    if json {
        assert!(output.stderr.is_empty());
        let response = envelope(output, 2);
        assert_eq!(response.error.unwrap().code, "INVALID_ARGS");
        assert!(response.data.is_none());
    } else {
        assert_eq!(output.status.code(), Some(3));
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("PREFLIGHT_BLOCKED"), "{stderr}");
        assert!(stderr.contains("visible interactive terminal"), "{stderr}");
    }
}

#[test]
fn codex_device_auth_rejects_non_terminal_streams_before_native_login() {
    for scope in ["desktop", "headless"] {
        rejected_device_auth(scope, false);
    }
}

#[test]
fn codex_device_auth_rejects_json_before_native_login() {
    for scope in ["desktop", "headless"] {
        rejected_device_auth(scope, true);
    }
}

#[test]
fn run_parse_errors_use_only_stderr_even_with_json() {
    let fixture = Fixture::new();
    for args in [
        &["run", "--json"][..],
        &["--json", "--config", "quota", "run", "codex", "work"],
        &["run", "codex", "work", "--json", "--"],
    ] {
        let output = fixture.invoke(args);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("Usage:") && stderr.contains(" run"),
            "{stderr}"
        );
    }
    let invalid = envelope(fixture.invoke(&["quota", "run", "--json"]), 2);
    assert_eq!(invalid.command, "quota");
    assert_eq!(invalid.error.unwrap().code, "INVALID_ARGS");
}

#[cfg(windows)]
#[test]
fn windows_overrides_rewrite_only_known_relocated_prefixes() {
    let fixture = Fixture::new();
    let root = fixture._root.path();
    let local = root.join("local");
    let temp = root.join("temp");
    fs::create_dir(&temp).unwrap();
    let desktop = local.join("desktop");
    write_auth(&desktop, "relocated");
    let data = fixture.home.join("acct-data");
    fs::create_dir(&data).unwrap();
    fs::write(data.join("pending.json"), "test marker").unwrap();
    fs::write(temp.join("annotations.toml"), "malformed = [").unwrap();

    let profile_link = root.join("profile-link");
    let local_link = root.join("local-link");
    let temp_link = root.join("temp-link");
    let nested_link = temp.join("nested-link");
    let unrelated_link = root.join("profile-link-other");
    for (link, target) in [
        (&profile_link, &fixture.home),
        (&local_link, &local),
        (&temp_link, &temp),
        (&nested_link, &fixture.home),
        (&unrelated_link, &fixture.home),
    ] {
        let output = Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/j"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    let data_override = root.join("PROFILE-LINK").join("acct-data");
    let invoke = |data: &Path, config: &Path, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_acct"))
            .current_dir(root)
            .env("USERPROFILE", &profile_link)
            .env("LOCALAPPDATA", &local_link)
            .env("APPDATA", local_link.join("appdata"))
            .env("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1")
            .env("TMP", &temp_link)
            .env("TEMP", &temp_link)
            .env("PATH", &fixture.bin)
            .arg("--data-dir")
            .arg(data)
            .arg("--codex-home")
            .arg(local_link.join("desktop"))
            .arg("--config")
            .arg(config)
            .arg("--json")
            .args(args)
            .output()
            .unwrap()
    };
    let config = temp_link.join("annotations.toml");
    let accounts = envelope(
        invoke(&data_override, &config, &["accounts", "list", "codex"]),
        0,
    )
    .data
    .unwrap();
    assert!(accounts["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|account| {
            account["active"] == true && account["alias"] == "relocated@example.test"
        }));
    let recover = envelope(invoke(&data_override, &config, &["recover"]), 3);
    assert_eq!(recover.error.unwrap().code, "RECOVERY_REQUIRED");
    let invalid = envelope(invoke(&data_override, &config, &["quota", "magpie"]), 2)
        .error
        .unwrap();
    assert!(invalid.message.contains("annotations TOML"));
    let blocked = envelope(
        invoke(
            &data_override,
            &temp_link.join("nested-link").join("annotations.toml"),
            &["quota", "magpie"],
        ),
        3,
    );
    assert_eq!(blocked.error.unwrap().code, "PREFLIGHT_BLOCKED");
    let blocked = envelope(
        invoke(
            &unrelated_link.join("acct-data"),
            &config,
            &["accounts", "list", "codex"],
        ),
        3,
    );
    assert_eq!(blocked.error.unwrap().code, "PREFLIGHT_BLOCKED");

    for link in [
        nested_link,
        unrelated_link,
        temp_link,
        local_link,
        profile_link,
    ] {
        fs::remove_dir(link).unwrap();
    }
}

#[test]
fn config_override_is_validated_before_live_requests() {
    let fixture = Fixture::new();
    let path = fixture._root.path().join("annotations.toml");
    for existing in [false, true] {
        if existing {
            fs::write(&path, "bad = [values").unwrap();
        }
        let output = fixture
            .executable()
            .args(["quota", "magpie", "--json", "--config"])
            .arg(&path)
            .output()
            .unwrap();
        let report = envelope(output, 2);
        let error = report.error.unwrap();
        assert_eq!(error.code, "INVALID_CONFIG");
        assert!(error
            .message
            .contains(if existing { "TOML" } else { "does not exist" }));
    }
}

#[test]
fn quota_all_combines_provider_results_and_surfaces_rejected_credentials() {
    let fixture = Fixture::new();
    rollout(&fixture.slot("good", true));
    #[cfg(unix)]
    {
        let agy = r#"{"status":"SUCCESS","command":{"data":{"groups":[{"buckets":[{"id":"gemini-5h","remaining_fraction":0.83734}]}]}}}"#;
        fixture.script(
            "agy",
            "",
            &format!("if [ \"$1\" = '--version' ]; then echo 1.5.27; else echo '{agy}'; fi\n"),
        );
        let (_, source) = fixture.import_agy_token("work");
        let live = fixture.home.join(".gemini/antigravity-cli");
        fs::create_dir_all(&live).unwrap();
        fs::copy(source, live.join(AGY_TOKEN_FILE)).unwrap();
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dir = fixture.home.join(".pi/agent");
    fs::create_dir_all(&dir).unwrap();
    let base = format!("http://{}/v1", listener.local_addr().unwrap());
    fs::write(
        dir.join("models.json"),
        json!({"providers":{"magpie":{"baseUrl":base}}}).to_string(),
    )
    .unwrap();
    fs::write(
        dir.join("auth.json"),
        r#"{"magpie":{"key":"cli-fixture-key"}}"#,
    )
    .unwrap();
    let annotation_file = fixture._root.path().join("overlay.toml");
    fs::write(
        &annotation_file,
        "[[annotations]]\nmodel = \"auto/example\"\nmultiplier = \"0x\"\n",
    )
    .unwrap();
    let server = thread::spawn(move || {
        for (path, status, body) in [
            (
                "/v1/magpie/quotas",
                "200 OK",
                r#"{"data":[{"provider":"fixture","name":"pool","windows":[{"name":"daily","remaining":42}]}]}"#,
            ),
            (
                "/v1/models",
                "200 OK",
                r#"{"data":[{"id":"auto/example"}]}"#,
            ),
            ("/v1/magpie/quotas", "401 Unauthorized", "cli-fixture-key"),
            ("/v1/models", "401 Unauthorized", "cli-fixture-key"),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let lines: Vec<_> = BufReader::new(&stream)
                .lines()
                .map(Result::unwrap)
                .take_while(|line| !line.is_empty())
                .collect();
            assert_eq!(lines[0], format!("GET {path} HTTP/1.1"));
            assert!(lines
                .iter()
                .any(|line| line == "authorization: Bearer cli-fixture-key"));
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    let output = fixture
        .executable()
        .args(["quota", "all", "--offline", "--json", "--config"])
        .arg(annotation_file)
        .output()
        .unwrap();
    let report = envelope(output, 5).data.unwrap();
    assert_eq!(report["codex"][0]["source"], "rollout_cache");
    #[cfg(windows)]
    assert_eq!(report["agy"][0]["error"]["code"], "CREDENTIAL_INVALID");
    #[cfg(unix)]
    assert_eq!(
        report["agy"][0]["error"]["details"]["reason"],
        "shared_login_quota_unsafe"
    );
    assert_eq!(report["magpie"]["models"][0], "auto/example");
    assert_eq!(report["magpie"]["annotations"][0]["source"], "annotated");
    assert_eq!(report["magpie"]["quotas"][0]["windows"][0]["remaining"], 42);
    let output = fixture.invoke(&["quota", "magpie", "--json"]);
    assert!(!String::from_utf8_lossy(&output.stdout).contains("cli-fixture-key"));
    let report = envelope(output, 4);
    assert_eq!(report.error.unwrap().code, "CREDENTIAL_INVALID");
    assert!(report.data.unwrap()["magpie"]["error"].is_object());
    server.join().unwrap();
}

#[test]
fn run_preserves_child_streams_and_exit_and_records_job_binding() {
    let fixture = Fixture::new();
    let slot = fixture.slot("work", true);
    let script = fixture.script("child",
        "@echo off\nif defined OPENAI_API_KEY exit /b 97\nif defined CODEX_API_KEY exit /b 98\nif defined CODEX_ACCESS_TOKEN exit /b 99\nset /p payload=\necho %payload%\necho {\"job_id\":\"job-123\"}\necho Restarted old as new job job-456\necho child-stderr 1>&2\necho %CODEX_HOME%\nexit /b 0\n",
        "test -z \"$OPENAI_API_KEY$CODEX_API_KEY$CODEX_ACCESS_TOKEN\" || exit 97\nread -r payload\nprintf '%s\\n' \"$payload\" '{\"job_id\":\"job-123\"}' 'Restarted old as new job job-456' \"$CODEX_HOME\"\nprintf 'child-stderr\\n' >&2\nexit 0\n");
    let mut child = fixture
        .executable()
        .env("OPENAI_API_KEY", "fixture-a")
        .env("CODEX_API_KEY", "fixture-b")
        .env("CODEX_ACCESS_TOKEN", "fixture-c")
        .args(["run", "codex", "work", "--json", "--"])
        .arg(&script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"from-stdin\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0), "{:?}", output);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let mut lines = stdout.lines();
    assert_eq!(lines.next(), Some("from-stdin"));
    assert_eq!(lines.next(), Some(r#"{"job_id":"job-123"}"#));
    assert_eq!(lines.next(), Some("Restarted old as new job job-456"));
    assert_eq!(
        Path::new(lines.next().unwrap()).canonicalize().unwrap(),
        slot.canonicalize().unwrap()
    );
    assert!(lines.next().is_none());
    assert_eq!(
        String::from_utf8(output.stderr).unwrap().trim(),
        "child-stderr"
    );

    let report = envelope(
        fixture.invoke(&["jobs", "list", "--limit", "1", "--json"]),
        0,
    );
    let data = report.data.unwrap();
    assert_eq!(data["bindings"].as_array().unwrap().len(), 1);
    assert_eq!(data["bindings"][0]["job_id"], "job-123");
    assert_eq!(data["bindings"][0]["alias"], "work");
    assert_eq!(data["bindings"][0]["provider"], "codex");
    assert_eq!(
        Path::new(data["bindings"][0]["home_dir"].as_str().unwrap())
            .canonicalize()
            .unwrap(),
        slot.canonicalize().unwrap()
    );
    let output = fixture
        .executable()
        .args([
            "run",
            "codex",
            "--for-job",
            "job-456",
            "--no-job-bind",
            "--",
        ])
        .arg(&script)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        envelope(fixture.invoke(&["jobs", "list", "--json"]), 0)
            .data
            .unwrap()["bindings"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let failure = fixture.script(
        "failed-child",
        "@echo off\necho failure-out\n1>&2 echo failure-err\nexit /b 19\n",
        "printf 'failure-out\\n'\nprintf 'failure-err\\n' >&2\nexit 19\n",
    );
    let launch_failure = || {
        fixture
            .executable()
            .args(["run", "codex", "work", "--no-job-bind", "--"])
            .arg(&failure)
            .output()
            .unwrap()
    };
    let failed = launch_failure();
    assert_eq!(failed.status.code(), Some(19));
    assert_eq!(
        String::from_utf8_lossy(&failed.stdout).trim(),
        "failure-out"
    );
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert_eq!(stderr.lines().next(), Some("failure-err"));
    assert!(stderr.contains("RECOVERY_REQUIRED"));
    let blocked = launch_failure();
    assert_eq!(blocked.status.code(), Some(3));
    assert!(blocked.stdout.is_empty());
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("RECOVERY_REQUIRED"));

    let output = fixture
        .executable()
        .args(["run", "codex", "../invalid", "--json", "--"])
        .arg(&script)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("INVALID_ARGS"));
}

#[test]
fn jobs_list_reads_legacy_codex_home_bindings() {
    let fixture = Fixture::new();
    fs::create_dir_all(&fixture.data).unwrap();
    fs::write(
        fixture.data.join("jobs.json"),
        json!({
            "legacy-job": {
                "job_id": "legacy-job",
                "alias": "work",
                "codex_home": "/legacy/codex-home",
                "created_at": "2026-12-11T00:00:00Z"
            }
        })
        .to_string(),
    )
    .unwrap();
    let data = envelope(fixture.invoke(&["jobs", "list", "--json"]), 0)
        .data
        .unwrap();
    assert_eq!(data["bindings"][0]["provider"], "codex");
    assert_eq!(data["bindings"][0]["home_dir"], "/legacy/codex-home");
    assert!(data["bindings"][0]["codex_home"].is_null());
    assert!(data["bindings"][0]["resume_command"].is_null());
    assert!(data["bindings"][0]["codex_owner"].is_null());
    // No restart hint exists without a concrete alternative alias.
    assert!(data["bindings"][0]["restart_hint"].is_null());
}

#[test]
fn ownerless_codex_jobs_resume_and_wakeup_plan_refuse_unverified_binding() {
    let fixture = Fixture::new();
    fs::create_dir_all(&fixture.data).unwrap();
    fs::write(
        fixture.data.join("jobs.json"),
        json!({
            "job-1": {
                "job_id": "job-1",
                "provider": "codex",
                "alias": "work",
                "home_dir": "/legacy/codex-home",
                "created_at": "2026-12-11T00:00:00Z"
            }
        })
        .to_string(),
    )
    .unwrap();

    let resume = envelope(
        fixture.invoke(&["jobs", "resume", "job-1", "--offline", "--json"]),
        0,
    )
    .data
    .unwrap();
    assert_eq!(resume["job_id"], "job-1");
    assert_eq!(resume["alias"], "work");
    assert_eq!(resume["slot_available"], false);
    assert_eq!(resume["resume_command"], "");
    assert!(resume["restart_hint"].is_null());

    let plan = envelope(
        fixture.invoke(&["wakeup", "plan", "--offline", "--json"]),
        0,
    )
    .data
    .unwrap();
    assert_eq!(plan["jobs"][0]["job_id"], "job-1");
    assert!(plan["jobs"][0]["resume_command"].is_null() || plan["jobs"][0]["resume_command"] == "");
    // The recorded home no longer exists, so neither a reset nor a wait is promised.
    assert_eq!(plan["jobs"][0]["slot_available"], false);
    assert!(plan["jobs"][0]["remaining_pct"].is_null());
    assert!(plan["jobs"][0]["wait_secs"].is_null());
    assert!(plan["jobs"][0]["earliest_reset_at"].is_null());
    assert!(plan["accounts"].is_array());

    let missing = envelope(
        fixture.invoke(&["jobs", "resume", "missing", "--offline", "--json"]),
        2,
    );
    assert_eq!(missing.error.unwrap().code, "INVALID_ARGS");
}

#[test]
fn offline_wakeup_plan_and_resume_never_lock_the_agy_vault() {
    let fixture = Fixture::new();
    fs::create_dir_all(&fixture.data).unwrap();
    fs::write(
        fixture.data.join("jobs.json"),
        json!({
            "agy-job": {
                "job_id": "agy-job",
                "provider": "agy",
                "alias": "daily",
                "home_dir": "/legacy/agy-home",
                "created_at": "2026-12-11T00:00:00Z"
            },
            "codex-job": {
                "job_id": "codex-job",
                "provider": "codex",
                "alias": "work",
                "home_dir": "/legacy/codex-home",
                "created_at": "2026-12-11T00:00:01Z"
            }
        })
        .to_string(),
    )
    .unwrap();

    envelope(
        fixture.invoke(&["wakeup", "plan", "--offline", "--json"]),
        0,
    );
    envelope(
        fixture.invoke(&["jobs", "resume", "agy-job", "--offline", "--json"]),
        0,
    );
    envelope(
        fixture.invoke(&["jobs", "resume", "codex-job", "--offline", "--json"]),
        0,
    );

    // `--offline` never touches the AGY vault: no lock file and no AGY homes appear.
    assert!(!fixture.data.join("operation.lock").exists());
    assert!(!fixture.data.join("agy-homes").exists());
    let mut entries: Vec<_> = fs::read_dir(&fixture.data)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    assert_eq!(entries, ["jobs.json"]);
}

#[test]
fn unsafe_job_ids_lose_their_resume_commands_in_json_and_text() {
    let fixture = Fixture::new();
    fs::create_dir_all(&fixture.data).unwrap();
    fs::write(
        fixture.data.join("jobs.json"),
        json!({
            "bad id; rm -rf /": {
                "job_id": "bad id; rm -rf /",
                "provider": "codex",
                "alias": "work",
                "home_dir": "/legacy/codex-home",
                "created_at": "2026-12-11T00:00:00Z"
            }
        })
        .to_string(),
    )
    .unwrap();

    let data = envelope(fixture.invoke(&["jobs", "list", "--json"]), 0)
        .data
        .unwrap();
    assert_eq!(data["bindings"][0]["job_id"], "bad id; rm -rf /");
    assert!(data["bindings"][0]["resume_command"].is_null());
    assert!(data["bindings"][0]["restart_hint"].is_null());

    let resume = envelope(
        fixture.invoke(&["jobs", "resume", "bad id; rm -rf /", "--offline", "--json"]),
        0,
    )
    .data
    .unwrap();
    assert_eq!(resume["resume_command"], "");
    assert!(resume["restart_hint"].is_null());

    // The human table renders an empty resume command as a dash.
    let output = fixture.invoke(&["jobs", "resume", "bad id; rm -rf /", "--offline"]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("bad id; rm -rf /"), "{text}");
    assert!(!text.contains("acct run"), "{text}");
    assert!(!text.contains("cospan"), "{text}");
}

#[test]
fn agy_bindings_get_no_invented_resume_command() {
    let fixture = Fixture::new();
    fs::create_dir_all(&fixture.data).unwrap();
    fs::write(
        fixture.data.join("jobs.json"),
        json!({
            "agy-job": {
                "job_id": "agy-job",
                "provider": "agy",
                "alias": "daily",
                "home_dir": "/legacy/agy-home",
                "created_at": "2026-12-11T00:00:00Z"
            }
        })
        .to_string(),
    )
    .unwrap();

    // `acct run agy --for-job <id> -- agy` would only launch a blank session, so neither
    // the listing nor the resume plan invents a recovery command for an AGY job.
    let data = envelope(fixture.invoke(&["jobs", "list", "--json"]), 0)
        .data
        .unwrap();
    assert!(data["bindings"][0]["resume_command"].is_null());
    assert!(data["bindings"][0]["restart_hint"].is_null());

    let resume = envelope(
        fixture.invoke(&["jobs", "resume", "agy-job", "--offline", "--json"]),
        0,
    )
    .data
    .unwrap();
    assert_eq!(resume["slot_available"], false);
    assert_eq!(resume["resume_command"], "");
    assert!(resume["restart_hint"].is_null());
}

#[test]
fn offline_wakeup_plan_tolerates_a_pending_agy_transaction() {
    let fixture = Fixture::new();
    fs::create_dir_all(&fixture.data).unwrap();
    fixture.slot("cw", true);
    fs::write(
        fixture.data.join("jobs.json"),
        json!({
            "agy-job": {
                "job_id": "agy-job",
                "provider": "agy",
                "alias": "daily",
                "home_dir": "/legacy/agy-home",
                "created_at": "2026-12-11T00:00:00Z"
            }
        })
        .to_string(),
    )
    .unwrap();
    // A pending AGY transaction fails every AGY read, but the Codex snapshot still counts.
    fs::write(
        fixture.data.join("agy-transaction.json"),
        r#"{"version":1,"platform":"linux","phase":"writing","recovery_required":false,"payload_b64":""}"#,
    )
    .unwrap();

    let plan = envelope(
        fixture.invoke(&["wakeup", "plan", "--offline", "--json"]),
        0,
    )
    .data
    .unwrap();
    assert!(plan["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|account| account["provider"] == "codex" && account["alias"] == "cw"));
    assert!(plan["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .all(|account| account["provider"] != "agy"));
    // An AGY job whose credential cannot be verified promises no reset at all.
    assert_eq!(plan["jobs"][0]["job_id"], "agy-job");
    assert_eq!(plan["jobs"][0]["slot_available"], false);
    assert!(plan["jobs"][0]["remaining_pct"].is_null());
    assert!(plan["jobs"][0]["wait_secs"].is_null());
    assert!(plan["jobs"][0]["earliest_reset_at"].is_null());
}

#[cfg(unix)]
#[test]
fn schedule_warmup_status_enable_and_disable() {
    let fixture = Fixture::new();
    let config = fixture._root.path().join("xdg-config");
    fixture.script("systemctl", "", "printf called > \"$0.called\"\nexit 91\n");
    let run = |args: &[&str]| {
        fixture
            .executable()
            .env("XDG_CONFIG_HOME", &config)
            .args(args)
            .output()
            .unwrap()
    };

    for action in ["status", "enable", "disable"] {
        let blocked = envelope(run(&["schedule", "warmup", action, "--json"]), 3);
        let error = blocked.error.unwrap();
        assert_eq!(error.code, "PREFLIGHT_BLOCKED");
        assert!(error.message.contains("non-default XDG_CONFIG_HOME"));
    }
    assert!(!config.exists());
    assert!(!fixture.bin.join("systemctl.called").exists());
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a dedicated disposable OS user with explicitly authorized fixture home"]
fn schedule_warmup_status_enable_and_disable_disposable_principal() {
    use std::{ffi::CStr, os::unix::ffi::OsStrExt};
    let designated = PathBuf::from(
        std::env::var_os("LF_TEST_DISPOSABLE_SCHEDULER_HOME")
            .expect("explicitly designate the disposable OS principal home"),
    );
    // The test must not inspect/change the real scheduler of a developer.
    let pw = unsafe { libc::getpwuid(libc::geteuid()) };
    assert!(!pw.is_null());
    let os_home = Path::new(std::ffi::OsStr::from_bytes(
        unsafe { CStr::from_ptr((*pw).pw_dir) }.to_bytes(),
    ))
    .canonicalize()
    .unwrap();
    assert_eq!(designated.canonicalize().unwrap(), os_home);
    assert!(os_home.starts_with(std::env::temp_dir().canonicalize().unwrap()));
    assert!(os_home
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("lf-scheduler-fixture-"));
    let config = os_home.join(".config");
    assert!(
        !config.exists(),
        "the disposable user must have no scheduler config"
    );
    let fixture = Fixture::new();
    fixture.script("systemctl", "", r#"
        [ "$1" = "--user" ] || exit 90
        case "$2" in
            show-environment|daemon-reload|enable|disable|is-enabled) exit 0 ;;
            show)
                unit="$HOME/.config/systemd/user/$7"
                case "$7" in acct-warmup-codex.timer|acct-warmup-codex.service) ;; *) exit 91 ;; esac
                if [ -f "$unit" ]; then printf 'LoadState=loaded\nFragmentPath=%s\nDropInPaths=\n' "$unit"
                else printf 'LoadState=not-found\nFragmentPath=\nDropInPaths=\n'; fi
                exit 0 ;;
            *) exit 92 ;;
        esac
    "#);
    let run = |args: &[&str]| {
        fixture
            .executable()
            .env("XDG_CONFIG_HOME", &config)
            .args(args)
            .output()
            .unwrap()
    };

    let status = envelope(run(&["schedule", "warmup", "status", "--json"]), 0)
        .data
        .unwrap();
    assert_eq!(status["enabled"], false);
    assert_eq!(status["backend"], "crontab");

    let enabled = envelope(run(&["schedule", "warmup", "enable", "--json"]), 0)
        .data
        .unwrap();
    assert_eq!(enabled["enabled"], true);
    assert_eq!(enabled["backend"], "systemd_user");
    assert_eq!(enabled["interval_mins"], 240);
    assert_eq!(enabled["all"], true);
    let timer = config.join("systemd/user/acct-warmup-codex.timer");
    let service = config.join("systemd/user/acct-warmup-codex.service");
    assert!(fs::read_to_string(&timer)
        .unwrap()
        .contains("OnUnitActiveSec=240min"));
    let service_text = fs::read_to_string(&service).unwrap();
    assert!(
        service_text.contains("warmup codex --all"),
        "{service_text}"
    );
    assert!(service_text.contains(&fixture.data.to_string_lossy().to_string()));

    let status = envelope(run(&["schedule", "warmup", "status", "--json"]), 0)
        .data
        .unwrap();
    assert_eq!(status["enabled"], true);
    assert_eq!(status["interval_mins"], 240);
    assert_eq!(status["accounts"], json!([]));

    let disabled = envelope(run(&["schedule", "warmup", "disable", "--json"]), 0)
        .data
        .unwrap();
    assert_eq!(disabled["enabled"], false);
    assert!(!timer.exists() && !service.exists());
}

#[test]
fn schedule_warmup_enable_rejects_conflicting_or_invalid_options() {
    let fixture = Fixture::new();
    let cases: [&[&str]; 8] = [
        &[
            "schedule",
            "warmup",
            "enable",
            "--after-reset",
            "--all",
            "--interval-mins",
            "5",
            "--json",
        ],
        &[
            "schedule",
            "warmup",
            "enable",
            "--after-reset",
            "--all",
            "--jitter-mins",
            "301",
            "--json",
        ],
        &["schedule", "warmup", "enable", "--after-reset", "--json"],
        &[
            "schedule",
            "warmup",
            "enable",
            "--interval-mins",
            "0",
            "--json",
        ],
        &[
            "schedule",
            "warmup",
            "enable",
            "--interval-mins",
            "60",
            "--cron",
            "0 * * * *",
            "--json",
        ],
        &[
            "schedule",
            "warmup",
            "enable",
            "--accounts",
            "primary",
            "--all",
            "--json",
        ],
        &[
            "schedule",
            "warmup",
            "enable",
            "--cron",
            "not a cron",
            "--json",
        ],
        &["schedule", "warmup", "enable", "--unknown", "--json"],
    ];
    for args in cases {
        assert_eq!(
            envelope(fixture.invoke(args), 2).error.unwrap().code,
            "INVALID_ARGS"
        );
    }
}

#[cfg(unix)]
#[test]
fn agy_business_quota_reports_project_billing_without_native_usage() {
    let fixture = Fixture::new();
    let source = fixture._root.path().join("business-token.json");
    fs::write(
        &source,
        json!({
            "auth_method": "business",
            "id_token_email": "biz@example.test",
            "project_id": "gcp-project-1",
            "location": "us-central1",
            "token": {"refresh_token": "fixture-refresh-biz"}
        })
        .to_string(),
    )
    .unwrap();
    let imported = envelope(
        fixture
            .executable()
            .args(["accounts", "import", "agy"])
            .arg(&source)
            .args(["--alias", "biz", "--json"])
            .output()
            .unwrap(),
        0,
    )
    .data
    .unwrap();
    assert_eq!(imported["alias"], "biz");

    let live = fixture.home.join(".gemini/antigravity-cli");
    fs::create_dir_all(&live).unwrap();
    fs::copy(&source, live.join(AGY_TOKEN_FILE)).unwrap();
    fixture.script(
        "agy",
        "",
        "if [ \"$1\" = '--version' ]; then echo 1.5.27; else exit 99; fi\n",
    );

    let report = envelope(fixture.invoke(&["quota", "agy", "--json"]), 0);
    let data = report.data.unwrap();
    let entries = data["agy"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(entry["alias"], "biz");
    assert_eq!(entry["auth_method"], "business");
    assert_eq!(entry["project_id"], "gcp-project-1");
    assert_eq!(entry["location"], "us-central1");
    assert_eq!(entry["source"], "project_billing");
    assert_eq!(
        entry["billing_note"],
        "GCP project billing. Consumer quota does not apply."
    );
    assert!(entry["error"].is_null());
    assert!(entry["buckets"]["gemini_5h"].is_null());

    let output = fixture.invoke(&["quota", "agy"]);
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("gcp-project-1"), "{text}");
}

#[test]
fn run_agy_isolates_the_home_and_binds_jobs_by_provider() {
    let fixture = Fixture::new();
    #[cfg(unix)]
    fixture.script(
        "agy",
        "",
        "if [ \"$1\" = --version ]; then echo 1.5.27; else exit 99; fi\n",
    );
    fixture.import_agy_token("work");
    let script = fixture.script(
        "agy-child",
        "@echo off\necho {\"job_id\":\"agy-job-1\"}\necho agy-child-stderr 1>&2\nexit /b 0\n",
        "printf '%s\\n' '{\"job_id\":\"agy-job-1\"}'\nprintf 'agy-child-stderr\\n' >&2\nexit 0\n",
    );
    let output = fixture
        .executable()
        .args(["run", "agy", "work", "--"])
        .arg(&script)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{:?}", output);
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        r#"{"job_id":"agy-job-1"}"#
    );
    assert_eq!(
        String::from_utf8(output.stderr).unwrap().trim(),
        "agy-child-stderr"
    );

    let data = envelope(fixture.invoke(&["jobs", "list", "--json"]), 0)
        .data
        .unwrap();
    let bindings = data["bindings"].as_array().unwrap();
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0]["job_id"], "agy-job-1");
    assert_eq!(bindings[0]["provider"], "agy");
    assert_eq!(bindings[0]["alias"], "work");
    assert!(bindings[0]["credential_id"].is_string());
    let home = Path::new(bindings[0]["home_dir"].as_str().unwrap())
        .canonicalize()
        .unwrap();
    assert_eq!(
        home.parent(),
        Some(
            fixture
                .data
                .join("agy-homes")
                .canonicalize()
                .unwrap()
                .as_path()
        )
    );
    assert!(home
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("slot-"));
    let human = fixture.invoke(&["jobs", "list"]);
    assert!(human.status.success());
    let human = String::from_utf8(human.stdout).unwrap();
    assert!(human.lines().next().unwrap().contains("Provider"));
    assert!(human.contains("agy"));

    fixture.import_agy_token("other");
    fixture.slot("work", true);
    for (provider, alias) in [("agy", "other"), ("codex", "work")] {
        let output = fixture
            .executable()
            .args(["run", provider, alias, "--"])
            .arg(&script)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0));
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("could not save job binding") && stderr.contains("already bound"));
    }

    envelope(
        fixture.invoke(&["accounts", "rename", "agy", "work", "renamed", "--json"]),
        0,
    );
    let renamed = envelope(fixture.invoke(&["jobs", "list", "--json"]), 0)
        .data
        .unwrap();
    assert_eq!(renamed["bindings"][0]["alias"], "renamed");
    assert_eq!(renamed["bindings"][0]["home_dir"], bindings[0]["home_dir"]);
    assert_eq!(
        renamed["bindings"][0]["credential_id"],
        bindings[0]["credential_id"]
    );

    let token = json!({
        "id_token_email":"work@example.test",
        "id_token":format!("header.{}.signature", URL_SAFE_NO_PAD.encode(json!({"sub":"fixture-work"}).to_string())),
        "auth_method":"consumer",
        "token":{"refresh_token":fixture_grant(&home, "rotated")}
    }).to_string();
    let rotate = fixture.script(
        "rotate",
        &format!("@echo off\n> \"%~1\" echo {token}\nexit /b 23\n"),
        &format!("printf '%s\\n' '{token}' > \"$1\"\nexit 23\n"),
    );
    let output = fixture
        .executable()
        .args([
            "run",
            "agy",
            "--for-job",
            "agy-job-1",
            "--no-job-bind",
            "--",
        ])
        .arg(&rotate)
        .arg(home.join(AGY_TOKEN_PATH))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(23), "{:?}", output);
    assert!(output.stderr.is_empty(), "{output:?}");
    let paths =
        acct_core::paths::Paths::from_dirs(fixture.home.clone(), fixture.data.clone(), None, None);
    let vault = acct_core::agy::slots::AgyStore::new(&paths).load().unwrap();
    let id = bindings[0]["credential_id"].as_str().unwrap();
    assert_eq!(
        vault.slot(id).unwrap().token_payload.token.refresh_token,
        fixture_grant(&home, "rotated")
    );
    envelope(
        fixture.invoke(&["accounts", "remove", "agy", "renamed", "--json"]),
        0,
    );
    let removed = envelope(fixture.invoke(&["jobs", "list", "--json"]), 0)
        .data
        .unwrap();
    assert_eq!(removed["bindings"], json!([]));
    assert!(!home.exists());
}

#[test]
fn run_agy_unconfirmed_rotation_is_retained_without_replacing_or_reusing_the_old_slot() {
    let fixture = Fixture::new();
    #[cfg(unix)]
    fixture.script(
        "agy",
        "",
        "if [ \"$1\" = --version ]; then echo 1.5.27; else exit 99; fi\n",
    );
    fixture.import_agy_token("work");
    let paths =
        acct_core::paths::Paths::from_dirs(fixture.home.clone(), fixture.data.clone(), None, None);
    let store = acct_core::agy::slots::AgyStore::new(&paths);
    let first = store.load().unwrap().credentials[0].clone();
    let marker = fixture
        .data
        .join("agy-homes")
        .join(format!("slot-{}", {
            ring::digest::digest(&ring::digest::SHA256, first.credential_id.as_bytes())
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        }))
        .join(AGY_TOKEN_PATH);
    let replacement = fixture_grant(&marker, "unconfirmed");
    let token = json!({"id_token_email":"work@example.test","token":{"refresh_token":replacement}})
        .to_string();
    let child = fixture.script(
        "rotate-unconfirmed",
        &format!("@echo off\n> \"%~1\" echo {token}\nexit /b 23\n"),
        &format!("printf '%s\\n' '{token}' > \"$1\"\nexit 23\n"),
    );
    let invoke = || {
        fixture
            .executable()
            .args(["run", "agy", "work", "--no-job-bind", "--"])
            .arg(&child)
            .arg(&marker)
            .output()
            .unwrap()
    };
    let first_run = invoke();
    assert_eq!(first_run.status.code(), Some(23));
    assert!(String::from_utf8_lossy(&first_run.stderr).contains("pending credential is preserved"));
    let after = store.load().unwrap();
    assert_eq!(
        after.slot(&first.credential_id).unwrap().token_payload,
        first.token_payload
    );
    assert_eq!(
        after.pending_refresh[&first.refresh_hash]
            .token
            .refresh_token,
        replacement
    );
    let next = invoke();
    assert_eq!(next.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&next.stderr).contains("pending unverified refresh"));
}

#[test]
fn run_agy_migrates_only_legacy_homes_with_matching_credentials() {
    let fixture = Fixture::new();
    #[cfg(unix)]
    fixture.script(
        "agy",
        "",
        "if [ \"$1\" = --version ]; then echo 1.5.27; else exit 99; fi\n",
    );
    let (_, original) = fixture.import_agy_token("work");
    let (_, unrelated) = fixture.import_agy_token("other");
    let legacy = fixture.data.join("agy-homes/work");
    let token_file = legacy.join(AGY_TOKEN_PATH);
    fs::create_dir_all(token_file.parent().unwrap()).unwrap();
    fs::write(legacy.join("settings.json"), "{}").unwrap();
    let mut jobs = json!({
        "legacy": {
            "job_id": "legacy",
            "provider": "agy",
            "alias": "work",
            "home_dir": legacy,
            "created_at": "2026-12-11T00:00:00Z"
        }
    });
    let jobs_path = fixture.data.join("jobs.json");
    let child = fixture.script("child", "@exit /b 0\n", "exit 0\n");
    let run = || {
        fixture
            .executable()
            .args(["run", "agy", "--for-job", "legacy", "--no-job-bind", "--"])
            .arg(&child)
            .output()
            .unwrap()
    };
    fs::copy(&unrelated, &token_file).unwrap();
    fs::write(&jobs_path, jobs.to_string()).unwrap();
    assert_eq!(run().status.code(), Some(3));
    assert_eq!(
        fs::read(&token_file).unwrap(),
        fs::read(&unrelated).unwrap()
    );

    // The legacy token temporarily belongs to a different slot, so the alias run creates
    // the hashed home without migrating it.
    let output = fixture
        .executable()
        .args(["run", "agy", "work", "--no-job-bind", "--"])
        .arg(&child)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    fs::copy(&original, &token_file).unwrap();
    let hashed = fs::read_dir(fixture.data.join("agy-homes"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.is_dir()
                && path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("slot-")
        })
        .unwrap();
    fs::write(hashed.join("settings.json"), "{\"custom\":true}").unwrap();
    let output = run();
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&output.stderr).contains("already contains data"));
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&jobs_path).unwrap()).unwrap(),
        jobs
    );
    assert_eq!(
        fs::read_to_string(legacy.join("settings.json")).unwrap(),
        "{}"
    );
    assert_eq!(
        fs::read_to_string(hashed.join("settings.json")).unwrap(),
        "{\"custom\":true}"
    );
    fs::remove_file(hashed.join("settings.json")).unwrap();
    fs::remove_file(hashed.join(AGY_TOKEN_PATH)).unwrap();
    fs::remove_dir(hashed.join("antigravity-cli")).unwrap();

    let output = run();
    assert!(output.status.success(), "{output:?}");
    let saved: Value = serde_json::from_slice(&fs::read(&jobs_path).unwrap()).unwrap();
    let home = Path::new(saved["legacy"]["home_dir"].as_str().unwrap());
    assert!(saved["legacy"]["credential_id"].is_string());
    assert!(home.join("settings.json").is_file());
    assert!(!legacy.exists());

    jobs["legacy"] = saved["legacy"].clone();
    jobs["legacy"]["home_dir"] = json!(fixture.data.join("agy-homes").join(".."));
    fs::write(&jobs_path, jobs.to_string()).unwrap();
    let output = run();
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid name"));
}

#[test]
fn run_agy_rejects_child_gemini_dir_overrides_before_creating_a_home() {
    let fixture = Fixture::new();
    fixture.import_agy_token("work");
    for args in [
        &["--gemini_dir", "elsewhere"][..],
        &["--gemini_dir=elsewhere"],
        &["-gemini_dir", "elsewhere"],
        &["-gemini_dir=elsewhere"],
    ] {
        let output = fixture
            .executable()
            .args(["run", "agy", "work", "--", "agy", "models"])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("INVALID_ARGS") && stderr.contains("manages --gemini_dir"));
    }
    assert!(!fixture.data.join("agy-homes").exists());
}

#[test]
fn warmup_returns_partial_failure_for_mixed_slots() {
    let fixture = Fixture::new();
    rollout(&fixture.slot("good", true));
    fixture.script(
        "codex",
        r#"@echo off
if "%~1"=="exec" goto warm
if "%~1"=="-c" if "%~3"=="app-server" if "%~4"=="--listen" if "%~5"=="stdio://" goto quota
exit /b 1
:warm
if not "%~2"=="--json" exit /b 2
echo called>"%~dp0warmup-called"
echo {"type":"thread.started","thread_id":"fixture-thread"}
echo {"type":"turn.started"}
echo {"type":"turn.completed","usage":{"input_tokens":1,"output_tokens":1}}
exit /b 0
:quota
set /p initial=
echo {"id":1,"result":{}}
set /p notification=
set /p quota=
echo called>"%~dp0warmup-quota-called"
echo {"id":2,"result":{"accountId":"account-good","rateLimits":{"primary":{"usedPercent":18,"windowDurationMins":300},"secondary":{"usedPercent":36,"windowDurationMins":10080}}}}
exit /b 0
"#,
        r#"if [ "$1" = exec ] && [ "$2" = --json ]; then
    : > "${0%/*}/warmup-called"
    printf '%s\n' '{"type":"thread.started","thread_id":"fixture-thread"}' '{"type":"turn.started"}' '{"type":"turn.completed","usage":{"input_tokens":1,"output_tokens":1}}'
    exit 0
fi
if [ "$1" = -c ] && [ "$3" = app-server ] && [ "$4" = --listen ] && [ "$5" = stdio:// ]; then
    IFS= read -r init || exit 90
    case "$init" in *'"id":1'*) ;; *) exit 91 ;; esac
    case "$init" in *'"method":"initialize"'*) ;; *) exit 92 ;; esac
    printf '%s\n' '{"id":1,"result":{}}'
    IFS= read -r notification || exit 93
    case "$notification" in *'"method":"initialized"'*) ;; *) exit 94 ;; esac
    IFS= read -r quota || exit 95
    case "$quota" in *'"id":2'*) ;; *) exit 96 ;; esac
    case "$quota" in *'"method":"account/rateLimits/read"'*) ;; *) exit 97 ;; esac
    : > "${0%/*}/warmup-quota-called"
    printf '%s\n' '{"id":2,"result":{"accountId":"account-good","rateLimits":{"primary":{"usedPercent":18,"windowDurationMins":300},"secondary":{"usedPercent":36,"windowDurationMins":10080}}}}'
    # Normal app-server shutdown: the parent closes stdin after this reply.
    if IFS= read -r extra; then exit 98; fi
    exit 0
fi
exit 1
"#,
    );
    // Legacy native tasks and old unmarked one-off calls are indistinguishable.
    // They must not dispatch against aliases without explicit re-authorization.
    let blocked = envelope(
        fixture.invoke(&["warmup", "codex", "good", "missing", "--json"]),
        3,
    );
    assert_eq!(blocked.error.as_ref().unwrap().code, "PREFLIGHT_BLOCKED");
    assert!(blocked.error.unwrap().message.contains("--manual"));
    assert!(!fixture.bin.join("warmup-called").exists());
    let output = fixture.invoke(&["warmup", "codex", "good", "missing", "--manual", "--json"]);
    let report = envelope(output, 5);
    assert!(fixture.bin.join("warmup-called").is_file());
    assert!(fixture.bin.join("warmup-quota-called").is_file());
    let data = report.data.unwrap();
    assert_eq!(data["results"][0]["windows"]["5h"]["remaining_pct"], 82.0);
    assert_eq!(data["results"][1]["error"]["code"], "INVALID_ARGS");

    rollout(&fixture.slot("zero-only", true));
    fixture.script("codex", "@echo off\nexit /b 0\n", "exit 0\n");
    let args = ["warmup", "codex", "zero-only", "--manual", "--json"];
    let uncertain = envelope(fixture.invoke(&args), 3);
    assert_eq!(uncertain.error.unwrap().code, "RECOVERY_REQUIRED");
    let blocked = envelope(fixture.invoke(&args), 3);
    assert_eq!(blocked.error.unwrap().code, "RECOVERY_REQUIRED");
}

#[test]
fn quota_all_retains_other_providers_and_doctor_flags_bad_annotations() {
    let fixture = Fixture::new();
    rollout(&fixture.slot("ready", true));
    fs::create_dir_all(&fixture.data).unwrap();
    fs::write(
        fixture.data.join("magpie-annotations.toml"),
        "bad = [fixture-hidden",
    )
    .unwrap();
    fs::write(fixture.data.join("agy-transaction.json"), "pending").unwrap();
    fixture.script("agy", "@echo off\necho 1.6.0\n", "echo 1.5.27\n");
    let report = envelope(fixture.invoke(&["quota", "all", "--offline", "--json"]), 5);
    let data = report.data.unwrap();
    assert_eq!(report.error.unwrap().code, "PARTIAL_FAILURE");
    assert_eq!(data["codex"][0]["windows"]["5h"]["remaining_pct"], 82.0);
    assert_eq!(data["agy_error"]["code"], "RECOVERY_REQUIRED");
    assert_eq!(data["magpie"]["error"]["code"], "INVALID_CONFIG");
    assert!(!data.to_string().contains("fixture-hidden"));
    let text = fixture.invoke(&["quota", "--offline"]);
    let stdout = String::from_utf8(text.stdout).unwrap();
    for expected in ["ready", "AGY", "RECOVERY_REQUIRED", "annotations TOML"] {
        assert!(stdout.contains(expected), "{stdout}");
    }
    let doctor = envelope(fixture.invoke(&["doctor", "--json"]), 0)
        .data
        .unwrap();
    assert!(doctor["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|check| check["check"] == "pi_magpie_config"
            && check["status"] == "fail"
            && check["message"].as_str().unwrap().contains("annotations")));
    let failed = envelope(
        fixture.invoke(&[
            "quota",
            "all",
            "--offline",
            "--account",
            "missing",
            "--json",
        ]),
        3,
    );
    assert_eq!(failed.error.unwrap().code, "RECOVERY_REQUIRED");
    assert_eq!(failed.data.unwrap()["codex_error"]["code"], "INVALID_ARGS");
}

#[test]
fn quota_all_retains_agy_project_when_codex_enumeration_and_gateway_selection_fail() {
    let fixture = Fixture::new();
    fs::write(fixture.home.join(".codex-accounts"), "invalid root").unwrap();
    let live = fixture.home.join(".gemini/antigravity-cli");
    fs::create_dir_all(&live).unwrap();
    fs::write(
        live.join(AGY_TOKEN_FILE),
        json!({
            "auth_method": "business", "project_id": "fixture-project",
            "id_token_email": "project@example.test",
            "token": {"refresh_token": "fixture-refresh"}
        })
        .to_string(),
    )
    .unwrap();
    fixture.script(
        "agy",
        "@echo off\nif \"%~1\"==\"--version\" (echo 1.6.0& exit /b 0)\nexit /b 99\n",
        "if [ \"$1\" = '--version' ]; then echo 1.5.27; else exit 99; fi\n",
    );
    let report = envelope(
        fixture.invoke(&[
            "quota",
            "all",
            "--offline",
            "--gateway",
            "https://unused.example.test",
            "--json",
        ]),
        5,
    );
    let data = report.data.unwrap();
    assert!(data["codex_error"].is_object());
    assert_eq!(data["agy"][0]["source"], "project_billing");
    assert_eq!(data["agy"][0]["project_id"], "fixture-project");
    assert!(data["agy"][0]["error"].is_null());
    assert_eq!(data["magpie"]["error"]["code"], "INVALID_ARGS");
}

#[test]
fn retry_setting_is_opt_in_validated_and_per_data_directory() {
    let f = Fixture::new();
    let read = || {
        envelope(f.invoke(&["--json", "settings", "agy-retry"]), 0)
            .data
            .unwrap()
    };
    assert_eq!(read(), json!({"enabled":false,"timeout_secs":180}));
    assert!(!f.data.exists());
    for (enabled, seconds, exit) in [("true", "2", 0), ("false", "0", 2), ("true", "86401", 2)] {
        envelope(
            f.invoke(&[
                "--json",
                "settings",
                "agy-retry",
                "--enabled",
                enabled,
                "--timeout-secs",
                seconds,
            ]),
            exit,
        );
        assert_eq!(read(), json!({"enabled":true,"timeout_secs":2}));
    }
    envelope(
        f.invoke(&["--json", "settings", "agy-retry", "--enabled", "false"]),
        2,
    );
    assert_eq!(read()["enabled"], true);
    envelope(
        f.invoke(&[
            "--json",
            "settings",
            "agy-retry",
            "--enabled",
            "false",
            "--timeout-secs",
            "2",
        ]),
        0,
    );
    assert_eq!(read()["enabled"], false);
    assert_eq!(read()["timeout_secs"], 2);
}

#[test]
fn automatic_save_adds_only_unmanaged_accounts_and_preserves_names() {
    let f = Fixture::new();
    let save = |provider: &str| {
        envelope(
            f.executable()
                .env("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1")
                .args(["--json", "accounts", "save-if-new", provider])
                .output()
                .unwrap(),
            0,
        )
        .data
        .unwrap()
    };
    assert_eq!(save("codex")["saved"], false);
    write_auth(&f.desktop, "first");
    assert_eq!(
        save("codex"),
        json!({"saved":true,"alias":"first@example.test"})
    );
    envelope(
        f.invoke(&[
            "--json",
            "accounts",
            "rename",
            "codex",
            "first@example.test",
            "named",
        ]),
        0,
    );
    assert_eq!(save("codex")["saved"], false);
    let list = envelope(f.invoke(&["--json", "accounts", "list", "codex"]), 0)
        .data
        .unwrap();
    assert_eq!(list["accounts"][0]["alias"], "named");
    let gemini = f.home.join(".gemini/antigravity-cli");
    fs::create_dir_all(&gemini).unwrap();
    let path = gemini.join(AGY_TOKEN_FILE);
    for (route, project, region, license, refresh, verified, added) in [
        (
            "consumer",
            None,
            None,
            None,
            "unverified-first",
            false,
            false,
        ),
        ("consumer", None, None, None, "first", true, true),
        ("consumer", None, None, None, "rotated", true, false),
        (
            "gcp",
            Some("sample-project"),
            Some("us"),
            Some("payg"),
            "project-us",
            true,
            true,
        ),
        (
            "gcp",
            Some("sample-project"),
            Some("us"),
            None,
            "ambiguous",
            true,
            false,
        ),
        (
            "gcp",
            Some("sample-project"),
            Some("eu"),
            Some("payg"),
            "project-eu",
            true,
            true,
        ),
        (
            "gcp",
            Some("sample-project"),
            Some("eu"),
            Some("enterprise"),
            "project-enterprise",
            true,
            true,
        ),
        (
            "gcp",
            Some("sample-project"),
            Some("eu"),
            Some("enterprise"),
            "project-enterprise",
            true,
            false,
        ),
    ] {
        fs::write(&path, json!({
            "id_token_email":"user@example.test","auth_method":route,"project_id":project,"location":region,"license_type":license,
            "id_token":verified.then(|| format!("header.{}.signature", URL_SAFE_NO_PAD.encode(json!({"sub":"fixture-same-user"}).to_string()))),
            "token":{"refresh_token":refresh}
        }).to_string()).unwrap();
        assert_eq!(save("agy")["saved"], added, "{route} {refresh}");
    }
    let roster = envelope(
        f.executable()
            .env("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1")
            .args(["accounts", "list", "agy", "--json"])
            .output()
            .unwrap(),
        0,
    )
    .data
    .unwrap();
    let rows = roster["accounts"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    assert!(rows
        .iter()
        .any(|r| r["alias"] == "user@example.test" && r["auth_method"] == "consumer"));
}

#[cfg(unix)]
#[test]
fn browser_login_checks_fresh_profile_without_leaking_or_waiting_for_the_browser() {
    let f = Fixture::new();
    let login = || f.invoke(&["accounts", "login", "agy", "new", "--json"]);
    f.script("agy", "", r#"
        if [ "$1" = "--version" ]; then printf '1.5.27\n'; exit 0; fi
        if [ "$2" = "login" ] && [ "$3" = "--status" ]; then exit 0; fi
        printf 'https://example.test/oauth?state=private-incomplete\n' >&2
        printf 'Sign-in complete. You can close this tab and return to your terminal.\n'
        (/bin/sleep 3) &
        printf '%s' '{"id_token_email":"new@example.test","token":{"refresh_token":"fixture-login-token"}}' > "jetski-standalone-oauth-token"
        exit 1
    "#);
    let start = std::time::Instant::now();
    let output = login();
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
    assert!(output.stderr.is_empty());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("fixture-login-token"));
    assert_eq!(envelope(output, 0).data.unwrap()["alias"], "new");
    f.script(
        "agy",
        "",
        "if [ \"$1\" = --version ]; then echo 1.5.27; exit 0; fi\necho 'Sign-in complete'; exit 1",
    );
    let failed = envelope(login(), 1).error.unwrap();
    assert_eq!(failed.code, "LOGIN_PROVIDER_EXIT");
    f.script(
        "agy",
        "",
        "if [ \"$1\" = --version ]; then echo 1.5.27; exit 0; fi\necho 'Sign-in complete'; exit 0",
    );
    let missing = envelope(login(), 4).error.unwrap();
    assert_eq!(missing.code, "LOGIN_NO_CREDENTIAL");
    assert!(!f.home.join(".gemini").exists());
}

#[cfg(unix)]
#[test]
fn retry_timer_stops_the_native_child_only_when_enabled_or_explicit() {
    let f = Fixture::new();
    for alias in [
        "worker-default",
        "worker-explicit",
        "worker-enabled",
        "worker-override",
    ] {
        f.import_agy_token(alias);
    }
    let agy = f.script("agy", "", r#"
        if [ "$1" = "--version" ]; then printf '1.5.27\n'; exit 0; fi
        printf '%s\n' 'AGY_ERROR: {"status":"RESOURCE_EXHAUSTED","error_code":429,"retryable":true}' >&2
        /bin/sleep 1.35
        printf 'native retry completed\n'
    "#);
    let launch = |alias: &str, extra: &[&str]| {
        f.executable()
            .args(["run", "agy", alias, "--no-job-bind"])
            .args(extra)
            .arg("--")
            .arg(&agy)
            .output()
            .unwrap()
    };
    let output = launch("worker-default", &[]);
    assert!(output.status.success(), "{:?}", output);
    assert!(String::from_utf8_lossy(&output.stdout).contains("retry completed"));
    assert_eq!(
        launch("worker-explicit", &["--retry-timeout-secs", "1"])
            .status
            .code(),
        Some(124)
    );
    let blocked = launch("worker-explicit", &[]);
    assert_eq!(blocked.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("RECOVERY_REQUIRED"));
    envelope(
        f.invoke(&[
            "--json",
            "settings",
            "agy-retry",
            "--enabled",
            "true",
            "--timeout-secs",
            "1",
        ]),
        0,
    );
    assert_eq!(launch("worker-enabled", &[]).status.code(), Some(124));
    assert!(launch("worker-override", &["--timeout-secs", "3"])
        .status
        .success());
}

#[test]
fn encrypted_backup_portable_restore_checks_integrity_and_never_overwrites() {
    const PASS: &str = "a long synthetic passphrase";
    fn operation(
        f: &Fixture,
        action: &str,
        name: &str,
        passphrase: &str,
        exit: i32,
    ) -> Envelope<Value> {
        let mut child = f
            .executable()
            .env("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1")
            .args(["--json", "backup", action, name, "--passphrase-stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(passphrase.as_bytes())
            .unwrap();
        let result = child.wait_with_output().unwrap();
        for bytes in [&result.stdout, &result.stderr] {
            let text = String::from_utf8_lossy(bytes);
            for forbidden in [passphrase, "fixture-refresh-", "@example.test"] {
                assert!(!text.contains(forbidden));
            }
        }
        envelope(result, exit)
    }
    let src = Fixture::new();
    let dest = Fixture::new();
    let empty = envelope(dest.invoke(&["--json", "backup", "list"]), 0)
        .data
        .unwrap();
    assert_eq!(empty["files"], json!([]));
    assert!(!dest.data.exists());
    let store = dest.data.join("backups");
    fs::create_dir_all(&store).unwrap();
    src.slot("separate", true);
    write_auth(&src.desktop, "shared");
    envelope(
        src.invoke(&["--json", "accounts", "save", "codex", "first"]),
        0,
    );
    src.import_agy_token("google");
    operation(&src, "create", "codex", "short", 2);
    operation(&dest, "restore", "../outside.acctbak", PASS, 2);
    for (provider, count) in [("codex", 2), ("agy", 1)] {
        let data = operation(&src, "create", provider, PASS, 0).data.unwrap();
        let name = data["name"].as_str().unwrap();
        let encrypted = fs::read(src.data.join("backups").join(name)).unwrap();
        for forbidden in [PASS, "fixture-refresh", "@example.test", "auth.json"] {
            assert!(!String::from_utf8_lossy(&encrypted).contains(forbidden));
        }
        let imported = store.join(name);
        fs::write(&imported, &encrypted).unwrap();
        let check = operation(&dest, "check", name, PASS, 0).data.unwrap();
        assert_eq!(check["accounts"], count);
        assert_eq!(check["skipped"], 0);
        assert_eq!(check["restored"], 0);
        let error = operation(&dest, "restore", name, "the wrong passphrase", 4)
            .error
            .unwrap();
        assert_eq!(error.code, "CREDENTIAL_INVALID");
        let mut corrupt = encrypted.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        fs::write(&imported, corrupt).unwrap();
        operation(&dest, "restore", name, PASS, 4);
        fs::write(&imported, encrypted).unwrap();
        assert_eq!(
            operation(&dest, "restore", name, PASS, 0).data.unwrap()["restored"],
            count
        );
        assert!(!dest.desktop.join("auth.json").exists());
        if provider == "codex" {
            let profile = dest.home.join(".codex-accounts/separate");
            let isolated = profile.join("auth.json");
            assert_eq!(
                fs::read(&isolated).unwrap(),
                fs::read(src.home.join(".codex-accounts/separate/auth.json")).unwrap()
            );
            write_auth(&profile, "replacement");
            envelope(
                dest.invoke(&["--json", "accounts", "rename", "codex", "first", "newname"]),
                0,
            );
        }
        let again = operation(&dest, "restore", name, PASS, 0).data.unwrap();
        assert_eq!(again["restored"], 0);
        assert_eq!(again["skipped"], count);
    }
    let saved = envelope(dest.invoke(&["--json", "accounts", "list", "codex"]), 0)
        .data
        .unwrap();
    assert_eq!(saved["accounts"][0]["alias"], "newname");
    assert_eq!(saved["accounts"][1]["email"], "replacement@example.test");
    let files = envelope(dest.invoke(&["--json", "backup", "list"]), 0)
        .data
        .unwrap();
    assert_eq!(files["files"].as_array().unwrap().len(), 2);
}

#[test]
fn agy_billing_malformed_cli_requests_never_launch_a_native_login() {
    let fixture = Fixture::new();
    for name in ["agy", "codex"] {
        fixture.script(
            name,
            "@echo off\necho unexpected > unexpected-native-login\nexit /b 99\n",
            "printf unexpected > unexpected-native-login\nexit 99\n",
        );
    }
    let id = "12345678-1234-4321-abcd-1234567890ab";
    for args in [
        vec![
            "accounts",
            "login",
            "agy",
            "fixture",
            "--agy-project",
            "project",
        ],
        vec![
            "accounts",
            "login",
            "agy",
            "fixture",
            "--agy-expected-identity",
            id,
        ],
        vec![
            "accounts",
            "login",
            "agy",
            "fixture",
            "--agy-billing",
            "gcp",
        ],
        vec![
            "accounts",
            "login",
            "agy",
            "fixture",
            "--agy-billing",
            "gcp",
            "--agy-project",
            "project",
        ],
        vec![
            "accounts",
            "login",
            "codex",
            "fixture",
            "--agy-billing",
            "subscription",
        ],
        vec![
            "accounts",
            "login",
            "agy",
            "fixture",
            "--agy-billing",
            "subscription",
            "--scope",
            "headless",
        ],
        vec![
            "accounts",
            "login",
            "agy",
            "fixture",
            "--agy-billing",
            "subscription",
            "--agy-project",
            "project",
        ],
        vec![
            "accounts",
            "login",
            "agy",
            "fixture",
            "--agy-billing",
            "subscription",
            "--expected-owner",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ],
        vec![
            "accounts",
            "login",
            "agy",
            "fixture",
            "--agy-billing",
            "subscription",
            "--agy-expected-identity",
            "untrusted",
        ],
    ] {
        let mut checked = args.clone();
        checked.push("--json");
        let response = envelope(fixture.invoke(&checked), 2);
        assert_eq!(response.error.unwrap().code, "INVALID_ARGS", "{checked:?}");
        assert!(!fixture
            ._root
            .path()
            .join("unexpected-native-login")
            .exists());
    }
    let help = fixture.invoke(&["accounts", "login", "--help"]);
    assert!(help.status.success());
    let text = String::from_utf8(help.stdout).unwrap();
    for flag in [
        "--agy-billing",
        "--agy-project",
        "--agy-location",
        "--agy-expected-identity",
        "--expect-new",
        "--expected-owner",
    ] {
        assert!(text.contains(flag), "{text:?}");
    }
    assert!(!fixture
        ._root
        .path()
        .join("unexpected-native-login")
        .exists());
    // Parse a human non-JSON malformed GCP route as well. No provider-specific
    // option is inferred and no real or synthetic native binary is launched.
    let output = fixture.invoke(&[
        "accounts",
        "login",
        "agy",
        "fixture",
        "--agy-billing",
        "gcp",
        "--agy-project",
        "contains space",
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(!fixture
        ._root
        .path()
        .join("unexpected-native-login")
        .exists());
}

#[test]
fn agy_region_attempt_receipt_and_local_project_note_are_exact_cli_contracts() {
    let fixture = Fixture::new();
    fixture.script(
        "agy",
        "@echo off\necho unexpected > unexpected-native-login\nexit /b 99\n",
        "printf unexpected > unexpected-native-login\nexit 99\n",
    );
    let id = "12345678-1234-4321-abcd-1234567890ab";
    let attempt = "22222222-2222-4222-abcd-222222222222";
    let missing = envelope(
        fixture.invoke(&["accounts", "login-receipt", "agy", attempt, "--json"]),
        0,
    )
    .data
    .unwrap();
    assert_eq!(missing["attempt"], attempt);
    assert!(missing["receipt"].is_null());
    assert!(!fixture.data.exists());
    let human = fixture.invoke(&["accounts", "login-receipt", "agy", attempt]);
    assert!(human.status.success());
    let visible = String::from_utf8(human.stdout).unwrap();
    assert!(visible.contains("No recent completed AGY login receipt"));
    assert!(!visible.contains(attempt));
    for args in [
        vec![
            "accounts",
            "login",
            "agy",
            "new",
            "--agy-billing",
            "subscription",
            "--agy-region-from",
            id,
        ],
        vec![
            "accounts",
            "login",
            "agy",
            "new",
            "--agy-billing",
            "gcp",
            "--agy-project",
            "fixture-project",
            "--agy-location",
            "eu",
            "--agy-region-from",
            id,
            "--agy-expected-identity",
            id,
        ],
        vec![
            "accounts",
            "login",
            "agy",
            "new",
            "--agy-billing",
            "subscription",
            "--agy-attempt",
            "bad",
        ],
        vec!["accounts", "login-receipt", "codex", attempt],
    ] {
        let mut args = args;
        args.push("--json");
        assert_eq!(
            envelope(fixture.invoke(&args), 2).error.unwrap().code,
            "INVALID_ARGS"
        );
    }
    let source = fixture._root.path().join("project-fixture.json");
    fs::write(&source,json!({"auth_method":"gcp","project_id":"fixture-project","region":"eu","id_token_email":"fixture@example.test","token":{"refresh_token":"synthetic-fixture-refresh"}}).to_string()).unwrap();
    let imported = fixture
        .executable()
        .args(["accounts", "import", "agy"])
        .arg(&source)
        .args(["--alias", "cloud-eu", "--json"])
        .output()
        .unwrap();
    assert!(envelope(imported, 0).ok);
    let note = envelope(
        fixture.invoke(&[
            "accounts",
            "agy-project-note",
            "fixture-project",
            "--name",
            "示例项目",
            "--json",
        ]),
        0,
    )
    .data
    .unwrap();
    assert_eq!(note["project_id"], "fixture-project");
    assert_eq!(note["project_name"], "示例项目");
    let list = envelope(fixture.invoke(&["accounts", "list", "agy", "--json"]), 0)
        .data
        .unwrap();
    let row = list["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["alias"] == "cloud-eu")
        .unwrap();
    assert_eq!(row["location"], "eu");
    assert_eq!(row["project_name"], "示例项目");
    let human = fixture.invoke(&["accounts", "list", "agy"]);
    assert!(human.status.success());
    let visible = String::from_utf8(human.stdout).unwrap();
    for item in [
        "Project ID",
        "Project name (local note)",
        "Region",
        "fixture-project",
        "示例项目",
        "eu",
    ] {
        assert!(visible.contains(item), "Missing {item}");
    }
    let cleared = envelope(
        fixture.invoke(&[
            "accounts",
            "agy-project-note",
            "fixture-project",
            "--clear",
            "--json",
        ]),
        0,
    )
    .data
    .unwrap();
    assert!(cleared["project_name"].is_null());
    assert!(!fixture
        ._root
        .path()
        .join("unexpected-native-login")
        .exists());
}
