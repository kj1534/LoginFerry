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
                "token": {"refresh_token": format!("fixture-refresh-{alias}")}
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
                  "refresh_token":"fixture-refresh-token","access_token":"fixture-access-token"},
        "last_refresh":"2026-12-10T00:00:00Z"
    }).to_string()).unwrap();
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
fn accounts_scope_disambiguates_same_named_desktop_and_headless_slots() {
    let fixture = Fixture::new();
    // 同名槽位：桌面槽位来自当前桌面凭据，无头槽位来自 ~/.codex-accounts。
    write_auth(&fixture.desktop, "shared");
    envelope(
        fixture.invoke(&["accounts", "save", "codex", "shared", "--json"]),
        0,
    );
    fixture.slot("shared", true);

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

#[test]
fn service_codex_status_reports_processes_and_source_owners() {
    let fixture = Fixture::new();
    let data = envelope(fixture.invoke(&["service", "codex", "status", "--json"]), 0)
        .data
        .unwrap();
    assert_eq!(data["action"], "status");
    assert_eq!(data["service"]["name"], "codex");
    assert!(data["details"]["pids"].is_array());
    assert!(data["details"]["sources"].is_array());
    let output = fixture.invoke(&["service", "codex", "status"]);
    assert!(output.status.success());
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
    assert_eq!(data["agy"][0]["error"]["code"], "COMMAND_FAILED");
    assert!(data["agy"][0]["error"]["message"]
        .as_str()
        .unwrap()
        .contains("AGY executable was not found"));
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
    fs::copy(source, live.join("antigravity-oauth-token")).unwrap();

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
        0,
    )
    .data
    .unwrap();
    let entries = filtered["agy"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["alias"], "work");
    assert_eq!(entries[0]["active"], true);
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
    assert!(entries.iter().all(|entry| entry["error"].is_null()));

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
    let fixture = Fixture::new();
    fixture.import_agy_token("work");
    fixture.script(
        "agy",
        "@echo off\nif \"%~1\"==\"--version\" (echo 1.5.27& exit /b 0)\n>&2 type \"%~dp0provider-error.txt\"\nexit /b 1\n",
        "if [ \"$1\" = '--version' ]; then echo 1.5.27; exit; fi\n/bin/cat \"${0%/*}/provider-error.txt\" >&2\nexit 1\n",
    );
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
        fs::write(
            fixture.bin.join("provider-error.txt"),
            format!("invalid_grant. Visit {url}\n"),
        )
        .unwrap();
        let verify = envelope(
            fixture.invoke(&["accounts", "verify", "agy", "work", "--json"]),
            0,
        )
        .data
        .unwrap();
        assert_eq!(verify["verified"], false);
        let quota = fixture.invoke(&["quota", "agy", "--json"]);
        assert!(!String::from_utf8_lossy(&quota.stdout).contains("fixture-secret"));
        let quota = envelope(quota, 3);
        assert_eq!(quota.error.as_ref().unwrap().code, "PREFLIGHT_BLOCKED");
        let top_level = quota.error.unwrap().details.unwrap();
        let data = quota.data.unwrap();
        let nested = &data["agy"][1]["error"]["details"];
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
        fs::copy(source, live.join("antigravity-oauth-token")).unwrap();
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
    let report = envelope(output, if cfg!(windows) { 5 } else { 0 })
        .data
        .unwrap();
    assert_eq!(report["codex"][0]["source"], "rollout_cache");
    #[cfg(windows)]
    assert_eq!(report["agy"][0]["error"]["code"], "COMMAND_FAILED");
    #[cfg(unix)]
    assert_eq!(
        report["agy"][0]["buckets"]["gemini_5h"]["remaining_pct"],
        83.73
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
        "@echo off\nif defined OPENAI_API_KEY exit /b 97\nif defined CODEX_API_KEY exit /b 98\nif defined CODEX_ACCESS_TOKEN exit /b 99\nset /p payload=\necho %payload%\necho {\"job_id\":\"job-123\"}\necho Restarted old as new job job-456\necho child-stderr 1>&2\necho %CODEX_HOME%\nexit /b 19\n",
        "test -z \"$OPENAI_API_KEY$CODEX_API_KEY$CODEX_ACCESS_TOKEN\" || exit 97\nread -r payload\nprintf '%s\\n' \"$payload\" '{\"job_id\":\"job-123\"}' 'Restarted old as new job job-456' \"$CODEX_HOME\"\nprintf 'child-stderr\\n' >&2\nexit 19\n");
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
    assert_eq!(output.status.code(), Some(19), "{:?}", output);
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
    assert_eq!(output.status.code(), Some(19));
    assert_eq!(
        envelope(fixture.invoke(&["jobs", "list", "--json"]), 0)
            .data
            .unwrap()["bindings"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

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
    assert_eq!(
        data["bindings"][0]["resume_command"],
        "acct run codex --for-job legacy-job -- cospan continue --id legacy-job --wait --prompt \"Continue\""
    );
    // No restart hint exists without a concrete alternative alias.
    assert!(data["bindings"][0]["restart_hint"].is_null());
}

#[test]
fn jobs_resume_and_wakeup_plan_report_resume_commands() {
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
    assert_eq!(
        resume["resume_command"],
        "acct run codex --for-job job-1 -- cospan continue --id job-1 --wait --prompt \"Continue\""
    );
    assert!(resume["restart_hint"].is_null());

    let plan = envelope(
        fixture.invoke(&["wakeup", "plan", "--offline", "--json"]),
        0,
    )
    .data
    .unwrap();
    assert_eq!(plan["jobs"][0]["job_id"], "job-1");
    assert!(plan["jobs"][0]["resume_command"].is_string());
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
    fixture.script("systemctl", "", "exit 0\n");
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
    let cases: [&[&str]; 5] = [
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
fn agy_business_quota_reports_the_gcp_fallback_note() {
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
    fs::copy(&source, live.join("antigravity-oauth-token")).unwrap();
    fixture.script(
        "agy",
        "",
        "if [ \"$1\" = '--version' ]; then echo 1.5.27; else echo 'no quota summary is available for this account'; fi\n",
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
    assert_eq!(entry["billing_note"], "GCP project billing (fallback)");
    assert!(entry["error"].is_null());
    assert!(entry["buckets"]["gemini_5h"].is_null());

    let output = fixture.invoke(&["quota", "agy"]);
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.contains("GCP project billing (fallback) (gcp-project-1)"),
        "{text}"
    );
}

#[test]
fn run_agy_isolates_the_home_and_binds_jobs_by_provider() {
    let fixture = Fixture::new();
    fixture.import_agy_token("work");
    let script = fixture.script(
        "agy-child",
        "@echo off\necho {\"job_id\":\"agy-job-1\"}\necho agy-child-stderr 1>&2\nexit /b 23\n",
        "printf '%s\\n' '{\"job_id\":\"agy-job-1\"}'\nprintf 'agy-child-stderr\\n' >&2\nexit 23\n",
    );
    let output = fixture
        .executable()
        .args(["run", "agy", "work", "--"])
        .arg(&script)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(23), "{:?}", output);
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
        assert_eq!(output.status.code(), Some(23));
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

    let token = r#"{"id_token_email":"work@example.test","token":{"refresh_token":"fixture-rotated-refresh"}}"#;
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
        .arg(home.join("antigravity-cli/antigravity-oauth-token"))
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
        "fixture-rotated-refresh"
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
fn run_agy_migrates_only_legacy_homes_with_matching_credentials() {
    let fixture = Fixture::new();
    let (_, original) = fixture.import_agy_token("work");
    let (_, unrelated) = fixture.import_agy_token("other");
    let legacy = fixture.data.join("agy-homes/work");
    let token_file = legacy.join("antigravity-cli/antigravity-oauth-token");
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
    fs::remove_file(hashed.join("antigravity-cli/antigravity-oauth-token")).unwrap();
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
        "@echo off\nif \"%~1\"==\"exec\" exit /b 0\nexit /b 1\n",
        "test \"$1\" = exec\n",
    );
    let output = fixture.invoke(&["warmup", "codex", "good", "missing", "--json"]);
    let report = envelope(output, 5);
    let data = report.data.unwrap();
    assert_eq!(data["results"][0]["windows"]["5h"]["remaining_pct"], 82.0);
    assert_eq!(data["results"][1]["error"]["code"], "INVALID_ARGS");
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
    fixture.script("agy", "@echo off\necho 1.5.27\n", "echo 1.5.27\n");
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
fn quota_all_retains_live_agy_when_codex_enumeration_and_gateway_selection_fail() {
    let fixture = Fixture::new();
    fs::write(fixture.home.join(".codex-accounts"), "invalid root").unwrap();
    let usage = r#"{"status":"SUCCESS","command":{"data":{"groups":[{"buckets":[{"id":"gemini-5h","remaining_fraction":0.5}]}]}}}"#;
    fixture.script(
        "agy",
        &format!("@echo off\nif \"%~1\"==\"--version\" (echo 1.5.27& exit /b 0)\necho {usage}\n"),
        &format!("if [ \"$1\" = '--version' ]; then echo 1.5.27; else echo '{usage}'; fi\n"),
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
    assert_eq!(
        data["agy"][0]["buckets"]["gemini_5h"]["remaining_pct"],
        50.0
    );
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
    let path = gemini.join("antigravity-oauth-token");
    for (route, refresh, added) in [
        ("consumer", "first", true),
        ("consumer", "rotated", false),
        ("gcp", "project", true),
        ("gcp", "project", false),
    ] {
        fs::write(&path, json!({
            "id_token_email":"user@example.test","auth_method":route,"project_id":"sample-project",
            "token":{"refresh_token":refresh}
        }).to_string()).unwrap();
        assert_eq!(save("agy")["saved"], added, "{route} {refresh}");
    }
}

#[cfg(unix)]
#[test]
fn browser_login_checks_fresh_profile_without_leaking_or_waiting_for_the_browser() {
    let f = Fixture::new();
    let login = || f.invoke(&["accounts", "login", "agy", "new", "--json"]);
    f.script("agy", "", r#"
        if [ "$3" = "--status" ]; then exit 0; fi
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
    f.script("agy", "", "echo 'Sign-in complete'; exit 1");
    let failed = envelope(login(), 1).error.unwrap();
    assert_eq!(failed.code, "LOGIN_PROVIDER_EXIT");
    f.script("agy", "", "echo 'Sign-in complete'; exit 0");
    let missing = envelope(login(), 4).error.unwrap();
    assert_eq!(missing.code, "LOGIN_NO_CREDENTIAL");
    assert!(!f.home.join(".gemini").exists());
}

#[cfg(unix)]
#[test]
fn retry_timer_stops_the_native_child_only_when_enabled_or_explicit() {
    let f = Fixture::new();
    f.import_agy_token("worker");
    let agy = f.script("agy", "", r#"
        printf '%s\n' 'AGY_ERROR: {"status":"RESOURCE_EXHAUSTED","error_code":429,"retryable":true}' >&2
        /bin/sleep 1.35
        printf 'native retry completed\n'
    "#);
    let launch = |extra: &[&str]| {
        f.executable()
            .args(["run", "agy", "worker", "--no-job-bind"])
            .args(extra)
            .arg("--")
            .arg(&agy)
            .output()
            .unwrap()
    };
    let output = launch(&[]);
    assert!(output.status.success(), "{:?}", output);
    assert!(String::from_utf8_lossy(&output.stdout).contains("retry completed"));
    assert_eq!(
        launch(&["--retry-timeout-secs", "1"]).status.code(),
        Some(124)
    );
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
    assert_eq!(launch(&[]).status.code(), Some(124));
    assert!(launch(&["--timeout-secs", "3"]).status.success());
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
            for forbidden in [passphrase, "fixture-refresh-token", "@example.test"] {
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
