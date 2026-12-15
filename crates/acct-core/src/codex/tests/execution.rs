use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    sync::Barrier,
    time::Instant,
};

use acct_protocol::{
    AccountProvider, AccountScope, AgyQuotaEntry, CodexQuotaEntry, CodexQuotaSource,
    CodexQuotaWindows, ErrorInfo, JobBinding, QuotaWindow,
};

use super::*;
use crate::{
    codex::{
        headless::{
            bind_job_entries, build_wakeup_plan_from, build_wakeup_plan_with_job_agy,
            is_safe_session_id, jobs_resume, list_jobs, restart_hint, resume_command,
            validate_alias, wakeup_plan, Headless, RunTarget,
        },
        quota::{self, QuotaOptions},
    },
    paths::Paths,
};

const MOCK: &str = r####"
use std::{env, fs, io::{self, BufRead, Write}, path::PathBuf, thread, time::Duration};

fn main() {
    for var in ["OPENAI_API_KEY", "CODEX_API_KEY", "CODEX_ACCESS_TOKEN"] {
        assert!(env::var_os(var).is_none());
    }
    let home = PathBuf::from(env::var_os("CODEX_HOME").unwrap());
    assert!(home.is_dir());
    let args: Vec<_> = env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "app-server") {
        if home.join("stall").exists() {
            let mut child = std::process::Command::new(env::current_exe().unwrap()).arg("descendant").spawn().unwrap();
            fs::write(home.join("child-pid"), child.id().to_string()).unwrap();
            let _ = child.wait();
            return;
        }
        assert!(args.ends_with(&["app-server".into(), "--listen".into(), "stdio://".into()]));
        if args.first().is_some_and(|arg| arg == "-c") {
            assert_eq!(args[1], r#"cli_auth_credentials_store="file""#);
        }
        let stdin = io::stdin();
        let mut lines = stdin.lock().lines();
        let mut out = io::stdout().lock();
        let init = lines.next().unwrap().unwrap();
        let version = concat!(r#""version":""#, env!("ACCT_TEST_VERSION"), '"');
        assert!(init.contains(r#""name":"acct""#) && init.contains(version));
        assert!(init.contains(r#""id":1"#) && init.contains(r#""method":"initialize""#));
        writeln!(out, r#"{{"method":"notice","id":1,"result":{{}}}}"#).unwrap();
        writeln!(out, r#"{{"id":1,"result":{{}}}}"#).unwrap();
        out.flush().unwrap();
        assert_eq!(lines.next().unwrap().unwrap(), r#"{"method":"initialized"}"#);
        let request = lines.next().unwrap().unwrap();
        assert!(request.contains(r#""id":2"#) && request.contains("account/rateLimits/read"));
        writeln!(out, "{}", r#"{"id":2,"result":{"ordinaryUsageAllowed":false,"rateLimits":{"primary":{"usedPercent":1}},"rateLimitsByLimitId":{"codex":{"planType":"plus","primary":{"windowDurationMins":10080,"usedPercent":130},"weekly":{"window_minutes":300,"used_percent":18,"resets_at":4102444800}}}}}"#).unwrap();
        out.flush().unwrap();
        return;
    }
    match args[0].as_str() {
        "descendant" => thread::sleep(Duration::from_secs(60)),
        "login" => {
            assert_eq!(&args[1..], ["-c", r#"cli_auth_credentials_store="file""#]);
            let config = fs::read_to_string(home.join("config.toml")).unwrap();
            assert!(config.contains(r#"cli_auth_credentials_store = "file""#));
            fs::write(home.join("auth.json"), include_bytes!("auth-fixture.json")).unwrap();
        }
        "stream" => {
            let config = fs::read_to_string(home.join("config.toml")).unwrap();
            assert!(config.contains(r#"cli_auth_credentials_store = "file""#));
            assert_eq!(home.file_name().unwrap(), args[1].as_str());
            io::stdout().write_all(b"{\"job_id\":\"json-id\"}\r\n[cospan] job start-id started\r\nRestarted old-id as new job new-id\nstdout\xff").unwrap();
            io::stderr().write_all(b"stderr\xfe\r\n").unwrap();
            std::process::exit(37);
        }
        "noop" => std::process::exit(29),
        "stderr-stream" => {
            io::stderr().write_all(b"[cospan] job err-id started\r\n").unwrap();
            io::stdout().write_all(b"out\n").unwrap();
            std::process::exit(5);
        }
        _ => panic!("unexpected arguments"),
    }
}
"####;

fn mock_binary(tmp: &TempDir) -> PathBuf {
    let path = tmp
        .path()
        .join(format!("mock-codex{}", std::env::consts::EXE_SUFFIX));
    let source = tmp.path().join("mock.rs");
    fs::write(&source, MOCK).unwrap();
    fs::write(tmp.path().join("auth-fixture.json"), auth("login", 1)).unwrap();
    let compiler = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let output = Command::new(compiler)
        .env("ACCT_TEST_VERSION", env!("CARGO_PKG_VERSION"))
        .arg(source)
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

fn headless(tmp: &TempDir) -> Headless {
    Headless::new(
        &tmp.path().join("accounts"),
        &tmp.path().join("data"),
        &tmp.path().join("desktop"),
    )
    .unwrap()
}

#[test]
fn app_server_rpc_uses_real_stdio_and_normalizes_windows() {
    let tmp = tempdir();
    let binary = mock_binary(&tmp);
    let home = headless(&tmp).init_headless_dir("slot").unwrap();
    fs::write(home.join("auth.json"), auth("login", 1)).unwrap();
    for scope in [AccountScope::Headless, AccountScope::Desktop] {
        let entry = quota::query(
            "slot",
            scope,
            &home,
            &QuotaOptions {
                binary: Some(binary.clone()),
                ..Default::default()
            },
        );
        assert_eq!(entry.source, CodexQuotaSource::LiveRpc, "{entry:?}");
        assert_eq!(entry.plan.as_deref(), Some("plus"));
        assert_eq!(entry.email.as_deref(), Some("login@example.test"));
        assert_eq!(entry.ordinary_usage_allowed, Some(false));
        let five = entry.windows.five_hour.unwrap();
        assert_eq!(five.remaining_pct, 82.0);
        assert_eq!(five.reset_at.as_deref(), Some("2100-01-01T00:00:00Z"));
        assert!(five.reset_in_secs.is_some());
        assert_eq!(entry.windows.seven_day.unwrap().remaining_pct, 0.0);
    }
}

#[cfg(windows)]
#[test]
fn windows_batch_codex_shim_preserves_file_auth_argument() {
    let tmp = tempdir();
    mock_binary(&tmp);
    let shim = tmp.path().join("codex.cmd");
    fs::write(&shim, b"@echo off\r\n\"%~dp0mock-codex.exe\" %*\r\n").unwrap();
    let launcher = headless(&tmp);
    let home = launcher.init_headless_dir("slot").unwrap();
    let command = [shim.with_extension("").into_os_string(), "noop".into()];
    assert_eq!(
        launcher
            .run(RunTarget::Alias("slot"), true, &command)
            .unwrap()
            .exit_code,
        29
    );
    let entry = quota::query(
        "slot",
        AccountScope::Headless,
        &home,
        &QuotaOptions {
            binary: Some(shim),
            ..Default::default()
        },
    );
    assert_eq!(entry.source, CodexQuotaSource::LiveRpc, "{entry:?}");
}

fn rollout(used: f64, at: &str, limit_id: Option<&str>) -> Value {
    json!({
        "timestamp": at, "type": "event_msg", "payload": {
            "type":"token_count", "rate_limits": {
                "limit_id": limit_id, "plan_type":"business", "ordinary_usage_allowed":true,
                "primary": {"used_percent": used, "resets_at": 0},
                "secondary": {"used_percent": -3, "window_minutes": 10080}
            }
        }
    })
}

#[test]
fn rollout_is_sorted_by_mtime_then_selects_latest_valid_event() {
    let tmp = tempdir();
    let home = tmp.path().join("slot");
    let sessions = home.join("sessions/2026/11/01");
    fs::create_dir_all(&sessions).unwrap();
    for index in 0..25 {
        let path = sessions.join(format!("rollout-{index:02}.jsonl"));
        let mut file = File::create(path).unwrap();
        let time = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000 + index);
        if index < 5 {
            writeln!(file, "{}", rollout(98.0, "2026-12-02T01:02:03Z", None)).unwrap();
        } else if index == 12 {
            writeln!(file, "not JSON").unwrap();
            writeln!(
                file,
                "{}",
                rollout(19.0, "2026-12-01T01:02:03Z", Some("codex"))
            )
            .unwrap();
            writeln!(file, "{}", rollout(90.0, "2026-11-30T00:00:03Z", None)).unwrap();
        } else {
            writeln!(file, "{}", rollout(71.0, "2026-11-29T00:00:00Z", None)).unwrap();
            writeln!(
                file,
                "{}",
                rollout(98.0, "2026-12-02T01:02:03Z", Some("other"))
            )
            .unwrap();
        }
        file.set_times(FileTimes::new().set_modified(time)).unwrap();
    }
    for offline in [false, true] {
        let entry = quota::query(
            "slot",
            AccountScope::Headless,
            &home,
            &QuotaOptions {
                binary: Some(tmp.path().join("absent")),
                offline,
                ..Default::default()
            },
        );
        assert_eq!(entry.source, CodexQuotaSource::RolloutCache);
        assert_eq!(entry.snapshot_at.as_deref(), Some("2026-12-01T01:02:03Z"));
        assert_eq!(entry.plan.as_deref(), Some("business"));
        assert_eq!(entry.ordinary_usage_allowed, Some(true));
        assert_eq!(entry.windows.five_hour.unwrap().remaining_pct, 81.0);
        assert_eq!(entry.windows.seven_day.unwrap().remaining_pct, 100.0);
        assert!(entry.fallback_reason.is_some());
    }
}

#[test]
fn unavailable_quota_keeps_the_rollout_source_and_failure_details() {
    let tmp = tempdir();
    for offline in [false, true] {
        let entry = quota::query(
            "empty",
            AccountScope::Headless,
            tmp.path(),
            &QuotaOptions {
                binary: Some(tmp.path().join("missing-codex")),
                offline,
                ..QuotaOptions::default()
            },
        );
        assert_eq!(entry.source, CodexQuotaSource::RolloutCache);
        assert!(entry.snapshot_at.is_none());
        assert!(entry.fallback_reason.is_some());
        assert_eq!(entry.error.unwrap().code, "COMMAND_FAILED");
    }
}

#[test]
fn rollout_continues_past_twenty_files_until_a_snapshot_exists() {
    let tmp = tempdir();
    let dir = tmp.path().join("sessions");
    fs::create_dir(&dir).unwrap();
    for index in 0..24 {
        let file = File::create(dir.join(format!("rollout-{index:02}.jsonl"))).unwrap();
        let at = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000 + index);
        if index == 0 {
            writeln!(&file, "{}", rollout(5.0, "2026-12-01T01:02:03Z", None)).unwrap();
        }
        file.set_times(FileTimes::new().set_modified(at)).unwrap();
    }
    let entry = quota::query(
        "slot",
        AccountScope::Headless,
        tmp.path(),
        &QuotaOptions {
            offline: true,
            ..Default::default()
        },
    );
    assert_eq!(entry.source, CodexQuotaSource::RolloutCache);
    assert_eq!(entry.windows.five_hour.unwrap().remaining_pct, 95.0);
}

#[test]
fn rpc_times_out_kills_the_server_tree_and_falls_back() {
    let tmp = tempdir();
    let binary = mock_binary(&tmp);
    let home = headless(&tmp).init_headless_dir("slot").unwrap();
    fs::write(home.join("stall"), "").unwrap();
    fs::create_dir(home.join("sessions")).unwrap();
    fs::write(
        home.join("sessions/rollout-test.jsonl"),
        rollout(20.0, "2026-12-01T00:00:00Z", None).to_string(),
    )
    .unwrap();
    let start = Instant::now();
    let result = quota::query(
        "slot",
        AccountScope::Headless,
        &home,
        &QuotaOptions {
            binary: Some(binary),
            timeout_secs: 1,
            offline: false,
        },
    );
    assert!(start.elapsed() < Duration::from_secs(10));
    assert_eq!(result.source, CodexQuotaSource::RolloutCache);
    assert!(result.fallback_reason.unwrap().contains("timed out"));
    let pid = fs::read_to_string(home.join("child-pid"))
        .unwrap()
        .parse::<u32>()
        .unwrap();
    #[cfg(unix)]
    {
        // An orphan killed with its parent may briefly remain as a zombie before
        // init reaps it. A zombie cannot keep the RPC pipe or execute code.
        let path = format!("/proc/{pid}/stat");
        let gone = || {
            fs::read_to_string(&path).map_or(true, |stat| {
                stat.rsplit_once(") ")
                    .is_some_and(|(_, rest)| rest.starts_with("Z "))
            })
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        while !gone() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(gone());
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, WAIT_OBJECT_0},
            System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE},
        };
        unsafe {
            let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            if !handle.is_null() {
                assert_eq!(WaitForSingleObject(handle, 2000), WAIT_OBJECT_0);
                CloseHandle(handle);
            }
        }
    }
}

#[test]
fn headless_login_save_import_verify_and_remove_stay_isolated() {
    let tmp = tempdir();
    let binary = mock_binary(&tmp);
    let desktop = tmp.path().join("desktop");
    fs::create_dir(&desktop).unwrap();
    fs::write(desktop.join("config.toml"), CONFIG).unwrap();
    let desktop_config = workspace::config_version(&desktop).unwrap();
    let headless = headless(&tmp);
    for invalid in [
        "",
        ".",
        "..",
        "active",
        "default",
        "has space",
        "a/b",
        "a\\b",
        "你好",
    ] {
        assert!(validate_alias(invalid).is_err());
    }
    validate_alias("a.-_b").unwrap();
    assert!(Headless::new(&desktop, &tmp.path().join("data"), &desktop).is_err());
    let home = headless.init_headless_dir("slot").unwrap();
    fs::write(
        home.join("config.toml"),
        "model = 'test'\ncli_auth_credentials_store = 'keyring'\n",
    )
    .unwrap();
    assert_eq!(
        headless
            .login_headless("slot", Some(&binary))
            .unwrap()
            .account_id,
        "login"
    );
    assert_eq!(headless.verify("slot").unwrap().email, "login@example.test");
    let config: toml::Table = fs::read_to_string(home.join("config.toml"))
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(config["model"].as_str(), Some("test"));
    assert_eq!(config["cli_auth_credentials_store"].as_str(), Some("file"));
    assert_eq!(headless.list_accounts().unwrap().accounts[0].alias, "slot");
    assert!(headless.import("slot", &desktop.join("auth.json")).is_err());
    assert!(headless.import("slot", &home.join("auth.json")).is_ok());
    fs::write(home.join("auth.json"), auth("login", 2)).unwrap();
    headless.save("slot").unwrap();
    fs::write(home.join("auth.json"), auth("login", 1)).unwrap();
    assert_eq!(
        headless.save("slot").unwrap_err().code(),
        "PREFLIGHT_BLOCKED"
    );
    headless.rename("slot", "new-slot").unwrap();
    assert!(headless.verify("slot").is_err());
    assert!(headless.verify("new-slot").is_ok());
    headless.remove("new-slot").unwrap();
    assert!(headless.list_accounts().unwrap().accounts.is_empty());
    assert_eq!(workspace::config_version(&desktop).unwrap(), desktop_config);
}

#[test]
fn run_forwards_raw_streams_exit_and_environment_and_binds_jobs() {
    let tmp = tempdir();
    let binary = mock_binary(&tmp);
    let launcher = headless(&tmp);
    launcher.init_headless_dir("slot").unwrap();
    let data = tmp.path().join("data");
    let launch = |target, alias| {
        let mut cmd = Command::new(&binary);
        cmd.args(["stream", alias]);
        for env in [
            "OPENAI_API_KEY",
            "CODEX_API_KEY",
            "CODEX_ACCESS_TOKEN",
            "CODEX_HOME",
        ] {
            cmd.env(env, "synthetic-overridden-value");
        }
        let mut out = Vec::new();
        let mut err = Vec::new();
        let result = launcher
            .run_with_output(target, &mut cmd, &mut out, &mut err)
            .unwrap();
        assert_eq!(result.exit_code, 37);
        assert!(result.binding_error.is_none());
        assert_eq!(out, b"{\"job_id\":\"json-id\"}\r\n[cospan] job start-id started\r\nRestarted old-id as new job new-id\nstdout\xff");
        assert_eq!(err, b"stderr\xfe\r\n");
    };
    launch(RunTarget::Alias("slot"), "slot");
    let jobs = list_jobs(&data, None).unwrap();
    assert_eq!(
        jobs.bindings
            .iter()
            .map(|job| job.job_id.as_str())
            .collect::<Vec<_>>(),
        ["json-id", "new-id", "start-id"]
    );
    assert!(jobs.bindings.iter().all(|binding| binding.alias == "slot"));
    assert_eq!(list_jobs(&data, Some(1)).unwrap().bindings.len(), 1);
    launcher.rename("slot", "renamed").unwrap();
    launch(RunTarget::ForJob("new-id"), "renamed");
    assert!(list_jobs(&data, None)
        .unwrap()
        .bindings
        .iter()
        .all(|job| job.alias == "renamed"));
    let args = [binary.into_os_string(), OsString::from("noop")];
    assert_eq!(
        launcher
            .run(RunTarget::ForJob("json-id"), true, &args)
            .unwrap()
            .exit_code,
        29
    );
    launcher.remove("renamed").unwrap();
    assert!(launcher
        .run(RunTarget::ForJob("new-id"), true, &args)
        .is_err());
}

#[test]
fn run_binds_jobs_announced_on_stderr() {
    let tmp = tempdir();
    let binary = mock_binary(&tmp);
    let launcher = headless(&tmp);
    launcher.init_headless_dir("slot").unwrap();
    let mut cmd = Command::new(&binary);
    cmd.arg("stderr-stream");
    let mut out = Vec::new();
    let mut err = Vec::new();
    let result = launcher
        .run_with_output(RunTarget::Alias("slot"), &mut cmd, &mut out, &mut err)
        .unwrap();
    assert_eq!(result.exit_code, 5);
    assert!(result.binding_error.is_none());
    assert_eq!(out, b"out\n");
    assert_eq!(err, b"[cospan] job err-id started\r\n");
    let jobs = list_jobs(&tmp.path().join("data"), None).unwrap();
    assert_eq!(
        jobs.bindings
            .iter()
            .map(|binding| binding.job_id.as_str())
            .collect::<Vec<_>>(),
        ["err-id"]
    );
    assert_eq!(jobs.bindings[0].provider, AccountProvider::Codex);
}

#[test]
fn job_bindings_accept_legacy_entries_and_reject_other_providers() {
    let tmp = tempdir();
    let binary = mock_binary(&tmp);
    let launcher = headless(&tmp);
    let home = launcher.init_headless_dir("slot").unwrap();
    let data = tmp.path().join("data");
    let home_dir = crate::journal::home_string(&home);
    let write = |jobs: Value| {
        fs::write(
            data.join("jobs.json"),
            crate::vault::encode_json(&jobs).unwrap(),
        )
        .unwrap();
    };

    write(json!({
        "legacy-job": {
            "job_id": "legacy-job",
            "alias": "slot",
            "codex_home": home_dir,
            "created_at": "2026-12-11T00:00:00Z"
        }
    }));
    let jobs = list_jobs(&data, None).unwrap();
    assert_eq!(jobs.bindings.len(), 1);
    assert_eq!(jobs.bindings[0].provider, AccountProvider::Codex);
    assert_eq!(jobs.bindings[0].home_dir, home_dir);

    let binding = |job: &str, provider: &str, home: &str| JobBinding {
        job_id: job.into(),
        provider: if provider == "agy" {
            AccountProvider::Agy
        } else {
            AccountProvider::Codex
        },
        alias: "slot".into(),
        credential_id: None,
        sub: None,
        home_dir: home.into(),
        created_at: "2026-12-11T00:00:00Z".into(),
        resume_command: None,
        restart_hint: None,
    };
    let mixed = json!({
        "codex-job": binding("codex-job", "codex", &home_dir),
        "agy-job": binding("agy-job", "agy", &home_dir),
    });
    write(mixed);
    let jobs = list_jobs(&data, None).unwrap();
    assert_eq!(jobs.bindings.len(), 2);

    let args = [binary.into_os_string(), OsString::from("noop")];
    let error = match launcher.run(RunTarget::ForJob("agy-job"), true, &args) {
        Err(error) => error,
        Ok(result) => panic!("expected a rejected job, got exit {}", result.exit_code),
    };
    assert!(matches!(error, CoreError::InvalidArgs(_)), "{error:?}");
    assert!(error.to_string().contains("bound to AGY"), "{error}");
    assert_eq!(
        launcher
            .run(RunTarget::ForJob("codex-job"), true, &args)
            .unwrap()
            .exit_code,
        29
    );
}

#[test]
fn warmup_executes_slots_in_parallel_and_keeps_partial_results() {
    let tmp = tempdir();
    let launcher = headless(&tmp);
    for alias in ["a", "b"] {
        launcher.init_headless_dir(alias).unwrap();
    }
    let barrier = Barrier::new(2);
    let results = launcher.warmup_with(
        &["a".into(), "b".into()],
        |path| {
            barrier.wait();
            if path.ends_with("b") {
                Err(CoreError::CommandFailed("failed".into()))
            } else {
                Ok(())
            }
        },
        |alias, path| CodexQuotaEntry {
            alias: alias.into(),
            scope: AccountScope::Headless,
            codex_home: path.display().to_string(),
            email: None,
            plan: None,
            source: CodexQuotaSource::LiveRpc,
            snapshot_at: None,
            ordinary_usage_allowed: None,
            rate_limit_reset_credits: None,
            windows: CodexQuotaWindows {
                five_hour: Some(QuotaWindow {
                    remaining_pct: 100.0,
                    reset_at: None,
                    reset_in_secs: None,
                }),
                seven_day: None,
            },
            fallback_reason: None,
            error: None,
        },
    );
    assert_eq!(
        results.results[0]
            .windows
            .five_hour
            .as_ref()
            .unwrap()
            .remaining_pct,
        100.0
    );
    assert_eq!(
        results.results[1].error.as_ref().unwrap().code,
        "COMMAND_FAILED"
    );
    assert!(results.results[1].windows.five_hour.is_some());
}

fn job(job_id: &str, provider: AccountProvider, alias: &str, home: &str, at: &str) -> JobBinding {
    JobBinding {
        job_id: job_id.into(),
        provider,
        alias: alias.into(),
        home_dir: home.into(),
        sub: None,
        credential_id: None,
        created_at: at.into(),
        resume_command: None,
        restart_hint: None,
    }
}

fn codex_entry(alias: &str, remaining: f64, reset_at: &str, reset_in_secs: u64) -> CodexQuotaEntry {
    serde_json::from_value(json!({
        "alias": alias,
        "scope": "headless",
        "codex_home": format!("/homes/{alias}"),
        "email": null,
        "plan": null,
        "source": "rollout_cache",
        "snapshot_at": null,
        "ordinary_usage_allowed": null,
        "windows": {
            "5h": {"remaining_pct": remaining, "reset_at": reset_at, "reset_in_secs": reset_in_secs},
            "7d": {"remaining_pct": 100.0, "reset_at": reset_at, "reset_in_secs": reset_in_secs}
        },
        "fallback_reason": null,
        "error": null
    }))
    .unwrap()
}

fn flagged_codex_entry(alias: &str) -> CodexQuotaEntry {
    let mut entry = codex_entry(alias, 100.0, "2100-01-01T00:00:00Z", 60);
    entry.ordinary_usage_allowed = Some(false);
    entry
}

fn agy_entry(alias: &str, remaining: f64, reset_at: &str, reset_in_secs: u64) -> AgyQuotaEntry {
    serde_json::from_value(json!({
        "alias": alias,
        "active": false,
        "source": "agy_usage_cli",
        "agy_version": null,
        "snapshot_at": null,
        "buckets": {
            "gemini_5h": {"remaining_pct": remaining, "reset_at": reset_at, "reset_in_secs": reset_in_secs},
            "gemini_weekly": null,
            "third_party_5h": null,
            "third_party_weekly": null
        },
        "error": null
    }))
    .unwrap()
}

#[test]
fn list_jobs_derives_resume_and_restart_hints_without_persisting_them() {
    let tmp = tempdir();
    let data = tmp.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let codex_home = tmp.path().join("homes/cw");
    fs::create_dir_all(&codex_home).unwrap();
    let agy_home = tmp.path().join("homes/daily");
    fs::create_dir_all(&agy_home).unwrap();
    let bind = |provider, alias: &str, home: &Path, id: &str| {
        bind_job_entries(
            &data,
            provider,
            alias,
            home,
            None,
            BTreeSet::from([id.to_string()]),
        )
        .unwrap();
    };
    bind(AccountProvider::Codex, "cw", &codex_home, "job-1");
    bind(AccountProvider::Agy, "daily", &agy_home, "job-2");

    let jobs = list_jobs(&data, None).unwrap();
    let find = |id: &str| {
        jobs.bindings
            .iter()
            .find(|binding| binding.job_id == id)
            .unwrap()
    };
    let codex = find("job-1");
    assert_eq!(
        codex.resume_command.as_deref(),
        Some(
            "acct run codex --for-job job-1 -- cospan continue --id job-1 --wait --prompt \"Continue\""
        )
    );
    // A `<ALT_ALIAS>` placeholder would be read as a shell redirection, so no restart
    // hint exists until a concrete alternative slot is known.
    assert_eq!(codex.restart_hint, None);
    assert_eq!(restart_hint(codex, None), None);
    assert_eq!(resume_command(codex), codex.resume_command.clone());
    assert_eq!(
        restart_hint(codex, Some("alt")),
        Some("acct run codex alt -- cospan restart job-1".into())
    );

    let agy = find("job-2");
    // `acct run agy --for-job` would only launch a blank session, so an AGY job gets no
    // synthesized resume command.
    assert_eq!(agy.resume_command, None);
    assert_eq!(agy.restart_hint, None);
    assert_eq!(
        restart_hint(agy, Some("alt")),
        Some("acct run agy alt -- agy".into())
    );

    // Hints are derived on read so `jobs.json` stays a plain binding table.
    let raw = fs::read_to_string(data.join("jobs.json")).unwrap();
    assert!(!raw.contains("resume_command"), "{raw}");
    assert!(!raw.contains("restart_hint"), "{raw}");
}

#[test]
fn wakeup_plan_marks_availability_and_alternatives() {
    const RESET: &str = "2100-01-01T00:00:00Z";
    let jobs = vec![
        job(
            "codex-1",
            AccountProvider::Codex,
            "cw",
            "/homes/cw",
            "2026-12-11T00:00:00Z",
        ),
        job(
            "agy-1",
            AccountProvider::Agy,
            "daily",
            "/homes/daily",
            "2026-12-11T00:00:01Z",
        ),
    ];
    let codex = [
        codex_entry("cw", 0.0, RESET, 600),
        codex_entry("alt", 75.0, RESET, 300),
        flagged_codex_entry("flag"),
    ];
    let agy = [agy_entry("daily", 0.0, RESET, 900)];
    // The exact credential `agy-1` is bound to, which the account entry cannot express.
    let job_agy = BTreeMap::from([("agy-1".to_string(), agy_entry("daily", 0.0, RESET, 900))]);
    let plan = build_wakeup_plan_with_job_agy(jobs, &codex, &agy, &job_agy, |_| true);

    assert_eq!(
        plan.jobs
            .iter()
            .map(|job| job.job_id.as_str())
            .collect::<Vec<_>>(),
        ["agy-1", "codex-1"]
    );
    let agy_job = &plan.jobs[0];
    assert!(!agy_job.slot_available);
    assert_eq!(agy_job.alternative_alias, None);
    assert_eq!(agy_job.wait_secs, Some(900));
    assert_eq!(agy_job.earliest_reset_at.as_deref(), Some(RESET));
    assert_eq!(agy_job.resume_command, "");
    assert_eq!(agy_job.restart_hint, None);

    let codex_job = &plan.jobs[1];
    assert!(!codex_job.slot_available);
    assert_eq!(codex_job.remaining_pct, Some(0.0));
    assert_eq!(codex_job.alternative_alias.as_deref(), Some("alt"));
    assert_eq!(codex_job.wait_secs, Some(600));
    assert_eq!(codex_job.earliest_reset_at.as_deref(), Some(RESET));
    assert_eq!(
        codex_job.resume_command,
        "acct run codex --for-job codex-1 -- cospan continue --id codex-1 --wait --prompt \"Continue\""
    );
    assert_eq!(
        codex_job.restart_hint.as_deref(),
        Some("acct run codex alt -- cospan restart codex-1")
    );

    let status = |alias: &str| {
        plan.accounts
            .iter()
            .find(|account| account.alias == alias)
            .unwrap()
    };
    assert!(!status("cw").available);
    assert_eq!(status("cw").remaining_pct, Some(0.0));
    assert!(status("alt").available);
    assert_eq!(status("alt").remaining_pct, Some(75.0));
    assert!(!status("flag").available);
    // A flagged account without an exhausted window has no reset time to promise.
    assert_eq!(status("flag").reset_in_secs, None);
    assert_eq!(status("flag").reset_at, None);
    assert!(!status("daily").available);
    assert_eq!(status("daily").scope, None);
    assert_eq!(status("alt").scope, Some(AccountScope::Headless));

    assert_eq!(plan.wait_secs, Some(600));
    assert_eq!(plan.earliest_reset_at.as_deref(), Some(RESET));
}

fn write_rollout(home: &Path, used: f64, reset_at: i64) {
    let dir = home.join("sessions");
    fs::create_dir_all(&dir).unwrap();
    let event = json!({
        "timestamp": "2026-12-01T00:00:00Z", "type": "event_msg", "payload": {
            "type": "token_count", "rate_limits": {
                "limit_id": null, "ordinary_usage_allowed": true,
                "primary": {"used_percent": used, "window_minutes": 300, "resets_at": reset_at},
                "secondary": {"used_percent": 10.0, "window_minutes": 10080, "resets_at": reset_at}
            }
        }
    });
    fs::write(dir.join("rollout-test.jsonl"), format!("{event}\n")).unwrap();
}

#[test]
fn jobs_resume_reads_the_bound_provider_and_plans_the_next_account() {
    let tmp = tempdir();
    let paths = Paths::from_dirs(
        tmp.path().to_owned(),
        tmp.path().join("data"),
        Some(tmp.path().join("desktop")),
        None,
    );
    fs::create_dir_all(&paths.data_dir).unwrap();
    let launcher = Headless::from_paths(&paths).unwrap();
    let empty = launcher.init_headless_dir("empty").unwrap();
    let full = launcher.init_headless_dir("full").unwrap();
    write_rollout(&empty, 100.0, 4_102_444_800);
    write_rollout(&full, 25.0, 4_102_444_800);
    bind_job_entries(
        &paths.data_dir,
        AccountProvider::Codex,
        "empty",
        &empty,
        None,
        BTreeSet::from(["job-empty".to_string()]),
    )
    .unwrap();

    // Offline quota reads the rollout cache, so this never spawns a Codex process.
    let plan = jobs_resume(&paths, "job-empty", true, 5).unwrap();
    assert_eq!(plan.job_id, "job-empty");
    assert_eq!(plan.provider, AccountProvider::Codex);
    assert_eq!(plan.alias, "empty");
    assert!(!plan.slot_available);
    assert_eq!(plan.remaining_pct, Some(0.0));
    assert_eq!(plan.alternative_alias.as_deref(), Some("full"));
    assert_eq!(
        plan.earliest_reset_at.as_deref(),
        Some("2100-01-01T00:00:00Z")
    );
    assert!(plan.wait_secs.is_some_and(|secs| secs > 0));
    assert_eq!(
        plan.resume_command,
        "acct run codex --for-job job-empty -- cospan continue --id job-empty --wait --prompt \"Continue\""
    );
    assert_eq!(
        plan.restart_hint.as_deref(),
        Some("acct run codex full -- cospan restart job-empty")
    );

    bind_job_entries(
        &paths.data_dir,
        AccountProvider::Codex,
        "full",
        &full,
        None,
        BTreeSet::from(["job-full".to_string()]),
    )
    .unwrap();
    let plan = jobs_resume(&paths, "job-full", true, 5).unwrap();
    assert!(plan.slot_available);
    assert_eq!(plan.remaining_pct, Some(75.0));
    assert_eq!(plan.wait_secs, Some(0));
    assert_eq!(plan.earliest_reset_at, None);
    // The other slot is exhausted, so no alternative is offered and no restart hint is
    // invented without a concrete alias.
    assert_eq!(plan.alternative_alias, None);
    assert_eq!(plan.restart_hint, None);

    assert!(matches!(
        jobs_resume(&paths, "missing", true, 5),
        Err(CoreError::InvalidArgs(_))
    ));
}

#[test]
fn unsafe_session_ids_get_no_synthesized_commands() {
    for id in [
        "",
        "-leading",
        "has space",
        "quote\"id",
        "semi;rm",
        "back`tick",
        "a/b",
        "ünïcode",
    ] {
        assert!(!is_safe_session_id(id), "{id}");
    }
    assert!(is_safe_session_id("job-1"));
    assert!(is_safe_session_id("3f2c:1a.b_c-d"));
    assert!(is_safe_session_id(&"a".repeat(128)));
    assert!(!is_safe_session_id(&"a".repeat(129)));

    for provider in [AccountProvider::Codex, AccountProvider::Agy] {
        let binding = job(
            "bad id; rm -rf /",
            provider,
            "slot",
            "/homes/slot",
            "2026-12-11T00:00:00Z",
        );
        assert_eq!(resume_command(&binding), None);
        assert_eq!(restart_hint(&binding, None), None);
        assert_eq!(restart_hint(&binding, Some("alt")), None);
    }
    // An alternative that is not a valid slot name cannot be quoted into a command.
    let binding = job(
        "job-1",
        AccountProvider::Codex,
        "slot",
        "/homes/slot",
        "2026-12-11T00:00:00Z",
    );
    assert_eq!(restart_hint(&binding, Some("bad alias")), None);
    assert_eq!(restart_hint(&binding, None), None);

    // `jobs list` keeps the binding but never emits an unsafe hint.
    let tmp = tempdir();
    let data = tmp.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let home = tmp.path().join("homes/cw");
    fs::create_dir_all(&home).unwrap();
    bind_job_entries(
        &data,
        AccountProvider::Codex,
        "cw",
        &home,
        None,
        BTreeSet::from(["bad id; rm".to_string()]),
    )
    .unwrap();
    let jobs = list_jobs(&data, None).unwrap();
    assert_eq!(jobs.bindings[0].resume_command, None);
    assert_eq!(jobs.bindings[0].restart_hint, None);
}

#[test]
fn reset_windows_follow_the_latest_exhausted_window_and_skip_errors() {
    const EARLY: &str = "2100-01-01T00:00:00Z";
    const LATE: &str = "2100-01-02T00:00:00Z";
    let failure = || {
        Some(ErrorInfo {
            code: "COMMAND_FAILED".into(),
            message: "quota read failed".into(),
            details: None,
        })
    };
    // Both windows are exhausted, so the account only frees up after the later reset.
    let mut both = codex_entry("both", 0.0, EARLY, 600);
    both.windows.seven_day = Some(QuotaWindow {
        remaining_pct: 0.0,
        reset_at: Some(LATE.into()),
        reset_in_secs: Some(900),
    });
    let flagged = flagged_codex_entry("flagged");
    let mut failed = codex_entry("failed", 0.0, EARLY, 600);
    failed.error = failure();
    let mut agy_failed = agy_entry("agy-failed", 0.0, EARLY, 600);
    agy_failed.error = failure();
    // One exhausted window without any reset time hides when the slot clears.
    let mut unknown = codex_entry("unknown", 0.0, EARLY, 600);
    unknown.windows.seven_day = Some(QuotaWindow {
        remaining_pct: 0.0,
        reset_at: None,
        reset_in_secs: None,
    });

    let plan = build_wakeup_plan_from(
        Vec::new(),
        &[both, flagged, failed, unknown],
        &[agy_failed],
        |_| true,
    );
    let status = |alias: &str| {
        plan.accounts
            .iter()
            .find(|account| account.alias == alias)
            .unwrap()
    };
    assert_eq!(status("both").reset_in_secs, Some(900));
    assert_eq!(status("both").reset_at.as_deref(), Some(LATE));
    assert_eq!(status("flagged").reset_in_secs, None);
    assert_eq!(status("flagged").reset_at, None);
    // A failed quota read never borrows another window's reset time.
    assert_eq!(status("failed").reset_in_secs, None);
    assert_eq!(status("failed").reset_at, None);
    assert_eq!(status("agy-failed").reset_in_secs, None);
    assert_eq!(status("agy-failed").reset_at, None);
    // An exhausted window with no reset time at all makes the account's reset unknown.
    assert_eq!(status("unknown").reset_in_secs, None);
    assert_eq!(status("unknown").reset_at, None);
    // Only the account with a real exhausted reset drives the global wait.
    assert_eq!(plan.wait_secs, Some(900));
    assert_eq!(plan.earliest_reset_at.as_deref(), Some(LATE));
}

#[test]
fn jobs_resume_reports_a_moved_binding_as_unavailable() {
    let tmp = tempdir();
    let paths = Paths::from_dirs(
        tmp.path().to_owned(),
        tmp.path().join("data"),
        Some(tmp.path().join("desktop")),
        None,
    );
    fs::create_dir_all(&paths.data_dir).unwrap();
    let launcher = Headless::from_paths(&paths).unwrap();
    let moved = launcher.init_headless_dir("moved").unwrap();
    let other = launcher.init_headless_dir("other").unwrap();
    write_rollout(&moved, 25.0, 4_102_444_800);
    write_rollout(&other, 25.0, 4_102_444_800);
    // The binding still names the alias, but its isolated home was moved or recreated.
    let stale_home = tmp.path().join("gone").display().to_string();
    let binding = job(
        "job-moved",
        AccountProvider::Codex,
        "moved",
        &stale_home,
        "2026-12-11T00:00:00Z",
    );
    fs::write(
        paths.data_dir.join("jobs.json"),
        encode_json(&std::collections::BTreeMap::from([(
            "job-moved".to_string(),
            binding,
        )]))
        .unwrap(),
    )
    .unwrap();

    let plan = jobs_resume(&paths, "job-moved", true, 5).unwrap();
    // The alias now resolves to a different home, so its quota says nothing about the job.
    assert!(!plan.slot_available);
    assert_eq!(plan.remaining_pct, None);
    assert_eq!(plan.alternative_alias.as_deref(), Some("other"));
    assert_eq!(
        plan.restart_hint.as_deref(),
        Some("acct run codex other -- cospan restart job-moved")
    );
    assert_eq!(
        plan.resume_command,
        "acct run codex --for-job job-moved -- cospan continue --id job-moved --wait --prompt \"Continue\""
    );
    // A moved binding has no trustworthy reset: another slot's window says nothing about
    // when this job's own home frees up again.
    assert_eq!(plan.wait_secs, None);
    assert_eq!(plan.earliest_reset_at, None);
}

#[test]
fn job_plans_only_trust_the_exact_bound_slot() {
    const RESET: &str = "2100-01-01T00:00:00Z";
    let jobs = vec![
        // The recorded home is gone, but the alias was reused by a healthy slot.
        job(
            "codex-moved",
            AccountProvider::Codex,
            "cw",
            "/homes/cw-gone",
            "2026-12-11T00:00:00Z",
        ),
        // A binding without a home can never be matched to a slot.
        job(
            "codex-no-home",
            AccountProvider::Codex,
            "cw",
            "",
            "2026-12-11T00:00:01Z",
        ),
        // The bound AGY credential was revoked even though the account has a healthy one.
        job(
            "agy-revoked",
            AccountProvider::Agy,
            "daily",
            "/homes/slot-daily",
            "2026-12-11T00:00:02Z",
        ),
    ];
    let codex = [
        codex_entry("cw", 90.0, RESET, 300),
        codex_entry("alt", 40.0, RESET, 300),
    ];
    let agy = [agy_entry("daily", 80.0, RESET, 600)];
    let plan = build_wakeup_plan_from(jobs, &codex, &agy, |binding| {
        binding.job_id != "agy-revoked"
    });

    let find = |id: &str| {
        plan.jobs
            .iter()
            .find(|job| job.job_id == id)
            .unwrap_or_else(|| panic!("missing job {id}"))
    };
    for id in ["codex-moved", "codex-no-home", "agy-revoked"] {
        let bound = find(id);
        assert!(!bound.slot_available, "{id}");
        assert_eq!(bound.remaining_pct, None, "{id}");
        assert_eq!(bound.wait_secs, None, "{id}");
        assert_eq!(bound.earliest_reset_at, None, "{id}");
    }
    // The moved Codex job may still be restarted on another healthy account.
    assert_eq!(
        find("codex-moved").alternative_alias.as_deref(),
        Some("alt")
    );

    // Account-level status stays clean: the AGY account itself is still usable.
    let daily = plan
        .accounts
        .iter()
        .find(|account| account.alias == "daily")
        .unwrap();
    assert!(daily.available);
    assert_eq!(daily.remaining_pct, Some(80.0));
    assert_eq!(plan.wait_secs, None);
}

#[test]
fn agy_jobs_never_borrow_their_accounts_healthy_slot() {
    const RESET: &str = "2100-01-01T00:00:00Z";
    let binding = job(
        "agy-bound",
        AccountProvider::Agy,
        "daily",
        "/homes/slot-daily",
        "2026-12-11T00:00:00Z",
    );
    // The account reports its healthy preferred slot, while the job is bound to an
    // exhausted credential on the same account.
    let account = agy_entry("daily", 80.0, RESET, 600);
    let bound = agy_entry("daily", 0.0, RESET, 900);
    let job_agy = BTreeMap::from([(binding.job_id.clone(), bound)]);
    let plan = build_wakeup_plan_with_job_agy(
        vec![binding.clone()],
        &[],
        std::slice::from_ref(&account),
        &job_agy,
        |_| true,
    );
    let planned = &plan.jobs[0];
    assert!(!planned.slot_available);
    assert_eq!(planned.remaining_pct, Some(0.0));
    assert_eq!(planned.wait_secs, Some(900));
    assert_eq!(planned.earliest_reset_at.as_deref(), Some(RESET));
    // The account itself stays usable through its healthy slot.
    let status = &plan.accounts[0];
    assert!(status.available);
    assert_eq!(status.remaining_pct, Some(80.0));
    assert_eq!(status.reset_in_secs, None);

    // Without the per-credential entry the exact slot is unknown: the plan reports no
    // availability instead of borrowing the account's healthy preferred slot.
    let fallback = build_wakeup_plan_from(vec![binding], &[], &[account], |_| true);
    let unknown = &fallback.jobs[0];
    assert!(!unknown.slot_available);
    assert_eq!(unknown.remaining_pct, None);
    assert_eq!(unknown.wait_secs, None);
    assert_eq!(unknown.earliest_reset_at, None);
    // The account-level summary still reports the account's healthy slot.
    assert!(fallback.accounts[0].available);
    assert_eq!(fallback.accounts[0].remaining_pct, Some(80.0));
    assert_eq!(fallback.wait_secs, None);
}

#[test]
fn blocked_jobs_never_inherit_another_slots_reset() {
    const RESET: &str = "2100-01-01T00:00:00Z";
    let mut failed = codex_entry("cw", 0.0, RESET, 600);
    failed.windows = CodexQuotaWindows::default();
    failed.error = Some(ErrorInfo {
        code: "COMMAND_FAILED".into(),
        message: "quota read failed".into(),
        details: None,
    });
    let plan = build_wakeup_plan_from(
        vec![job(
            "job-failed",
            AccountProvider::Codex,
            "cw",
            "/homes/cw",
            "2026-12-11T00:00:00Z",
        )],
        &[failed, codex_entry("alt", 100.0, RESET, 300)],
        &[],
        |_| true,
    );
    let failed_job = &plan.jobs[0];
    assert!(!failed_job.slot_available);
    assert_eq!(failed_job.remaining_pct, None);
    // The failed slot has no reset of its own, and `alt`'s window says nothing about it.
    assert_eq!(failed_job.wait_secs, None);
    assert_eq!(failed_job.earliest_reset_at, None);
    assert_eq!(plan.wait_secs, None);
    assert_eq!(plan.earliest_reset_at, None);
}

#[test]
fn offline_wakeup_plan_survives_an_unreadable_agy_vault() {
    let tmp = tempdir();
    let paths = Paths::from_dirs(
        tmp.path().to_owned(),
        tmp.path().join("data"),
        Some(tmp.path().join("desktop")),
        None,
    );
    fs::create_dir_all(&paths.data_dir).unwrap();
    let launcher = Headless::from_paths(&paths).unwrap();
    let home = launcher.init_headless_dir("cw").unwrap();
    write_rollout(&home, 25.0, 4_102_444_800);
    bind_job_entries(
        &paths.data_dir,
        AccountProvider::Codex,
        "cw",
        &home,
        None,
        BTreeSet::from(["job-codex".to_string()]),
    )
    .unwrap();
    let agy_home = paths.agy_homes_dir().join("slot-daily");
    fs::create_dir_all(&agy_home).unwrap();
    bind_job_entries(
        &paths.data_dir,
        AccountProvider::Agy,
        "daily",
        &agy_home,
        None,
        BTreeSet::from(["job-agy".to_string()]),
    )
    .unwrap();
    // A pending AGY transaction fails every AGY read, including `offline_entries`.
    fs::write(
        paths.data_dir.join("agy-transaction.json"),
        r#"{"version":1,"platform":"linux","phase":"writing","recovery_required":false,"payload_b64":""}"#,
    )
    .unwrap();

    let plan = wakeup_plan(&paths, true, 5).unwrap();
    let codex_job = plan
        .jobs
        .iter()
        .find(|job| job.job_id == "job-codex")
        .unwrap();
    assert!(codex_job.slot_available);
    assert_eq!(codex_job.remaining_pct, Some(75.0));
    assert_eq!(codex_job.wait_secs, Some(0));
    let agy_job = plan
        .jobs
        .iter()
        .find(|job| job.job_id == "job-agy")
        .unwrap();
    assert!(!agy_job.slot_available);
    assert_eq!(agy_job.remaining_pct, None);
    assert_eq!(agy_job.wait_secs, None);
    assert_eq!(agy_job.earliest_reset_at, None);
    // No AGY account status is invented from a failed offline read.
    assert!(plan
        .accounts
        .iter()
        .all(|account| account.provider == AccountProvider::Codex));
}

#[test]
fn offline_wakeup_plan_never_locks_the_agy_vault() {
    let tmp = tempdir();
    let paths = Paths::from_dirs(
        tmp.path().to_owned(),
        tmp.path().join("data"),
        Some(tmp.path().join("desktop")),
        None,
    );
    fs::create_dir_all(&paths.data_dir).unwrap();
    // Both providers have a job, so planning exercises every offline read path.
    fs::write(
        paths.data_dir.join("jobs.json"),
        encode_json(&BTreeMap::from([
            (
                "job-codex".to_string(),
                job(
                    "job-codex",
                    AccountProvider::Codex,
                    "cw",
                    "/homes/cw",
                    "2026-12-11T00:00:00Z",
                ),
            ),
            (
                "job-agy".to_string(),
                job(
                    "job-agy",
                    AccountProvider::Agy,
                    "daily",
                    "/homes/daily",
                    "2026-12-11T00:00:01Z",
                ),
            ),
        ]))
        .unwrap(),
    )
    .unwrap();

    let plan = wakeup_plan(&paths, true, 5).unwrap();
    assert_eq!(plan.jobs.len(), 2);
    assert!(plan.jobs.iter().all(|job| !job.slot_available));
    // `--offline` must not lock the AGY vault or materialize any local state.
    assert!(!paths.data_dir.join("operation.lock").exists());
    assert!(!paths.agy_homes_dir().exists());
    let mut entries: Vec<_> = fs::read_dir(&paths.data_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    assert_eq!(entries, ["jobs.json"]);
}
