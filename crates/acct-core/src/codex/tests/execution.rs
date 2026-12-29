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
            bind_job_entries_with_owner, build_wakeup_plan_from, build_wakeup_plan_with_job_agy,
            is_safe_session_id, jobs_resume, list_jobs, restart_hint, resume_command,
            validate_alias, wakeup_plan, Headless, RunTarget,
        },
        quota::{self, QuotaOptions},
    },
    paths::Paths,
};

const MOCK: &str = r####"
use std::{env, fs, io::{self, BufRead, Write}, path::PathBuf, thread, time::Duration};

fn fail_helper() {
    let mut child = std::process::Command::new(env::current_exe().unwrap());
    child.arg("probe-helper-fail").stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        child.process_group(0);
    }
    child.spawn().unwrap();
}

fn main() {
    for var in ["OPENAI_API_KEY", "CODEX_API_KEY", "CODEX_ACCESS_TOKEN"] {
        assert!(env::var_os(var).is_none());
    }
    let home = PathBuf::from(env::var_os("CODEX_HOME").unwrap());
    assert!(home.is_dir());
    let args: Vec<_> = env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "app-server") {
        if home.join("record-probes").exists() { fs::write(home.join("quota-called"), b"synthetic").unwrap(); }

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
        if home.join("quota-helper-fail").exists() { fail_helper(); }
        return;
    }
    match args[0].as_str() {
        "exec" => {
            assert!(args.iter().any(|arg| arg == "--json"));
            assert!(args.iter().any(|arg| arg == r#"cli_auth_credentials_store="file""#));
            assert!(args.ends_with(&["read-only".into(), "Reply OK".into()]));
            let mode = fs::read_to_string(home.join("warmup-mode")).unwrap_or_else(|_| "good".into());
            fs::write(home.join("warmup-called"), b"synthetic").unwrap();
            if mode == "text-only" { println!("OK"); return; }
            println!("{}",r#"{"type":"thread.started","thread_id":"synthetic-thread"}"#);
            println!("{}",r#"{"type":"turn.started"}"#);
            println!("{}",r#"{"type":"item.completed","item":{"type":"agent_message","text":"sensitive-shaped-synthetic-text"}}"#);
            if mode == "partial" {return;}
            if mode == "turn-fail" {println!("{}",r#"{"type":"turn.failed","error":{"message":"synthetic failure"}}"#);return;}
            println!("{}",r#"{"type":"turn.completed","usage":{"input_tokens":4,"cached_input_tokens":0,"output_tokens":2}}"#);
            if mode == "root-fail" {std::process::exit(17);}
            if mode == "helper-fail" {fail_helper();}
        }
        "probe-helper-fail" => { thread::sleep(Duration::from_millis(180)); std::process::exit(17); }
        "descendant" => thread::sleep(Duration::from_secs(60)),
        "login" => {
            let executable = env::current_exe().unwrap();
            let fixtures = executable.parent().unwrap();
            if args[1..] == ["--help"] {
                assert_eq!(env::current_dir().unwrap().canonicalize().unwrap(), home.canonicalize().unwrap());
                if let Ok(help) = fs::read_to_string(fixtures.join("device-auth-help")) {
                    println!("{help}");
                }
                return;
            }
            if args[1..] == ["-c", r#"cli_auth_credentials_store="file""#, "--device-auth"] {
                assert_eq!(env::current_dir().unwrap().canonicalize().unwrap(), home.canonicalize().unwrap());
                fs::write(fixtures.join("device-auth-called"), b"synthetic").unwrap();
                if fixtures.join("device-auth-refused").exists() { std::process::exit(17); }
            } else {
                assert_eq!(&args[1..], ["-c", r#"cli_auth_credentials_store="file""#]);
                fs::write(fixtures.join("browser-login-called"), b"synthetic").unwrap();
            }
            // Headless staging has a file-storage config; shared staging is
            // a fresh .login-* directory and relies on the exact -c flag above.
            if !home.file_name().unwrap().to_string_lossy().starts_with(".login-") {
                let config = fs::read_to_string(home.join("config.toml")).unwrap();
                assert!(config.contains(r#"cli_auth_credentials_store = "file""#));
            } else {
                assert!(!home.join("config.toml").exists());
            }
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

#[test]
fn warmup_requires_this_turn_and_natural_tree_completion() {
    let tmp = tempdir();
    let h = headless(&tmp);
    let home = h.init_headless_dir("slot").unwrap();
    let options = QuotaOptions {
        binary: Some(mock_binary(&tmp)),
        timeout_secs: 5,
        ..Default::default()
    };
    fs::write(home.join("record-probes"), b"synthetic").unwrap();
    let aliases = ["slot".to_owned()];
    fs::write(home.join("auth.json"), auth("slot", 70)).unwrap();
    for _ in 0..2 {
        let row = h.warmup(&aliases, &options).results.remove(0);
        assert!(row.error.is_none(), "{row:?}");
        assert!(home.join("quota-called").exists());
        fs::remove_file(home.join("quota-called")).unwrap();
    }
    for (index, mode) in [
        "text-only",
        "partial",
        "turn-fail",
        "root-fail",
        "helper-fail",
    ]
    .iter()
    .enumerate()
    {
        let raw = auth("slot", 71 + index as u8);
        fs::write(home.join("auth.json"), &raw).unwrap();
        fs::write(home.join("warmup-mode"), mode).unwrap();
        let row = h.warmup(&aliases, &options).results.remove(0);
        let error = row.error.expect(mode);
        assert_eq!(error.code, "RECOVERY_REQUIRED", "{mode}: {error:?}");
        assert!(!error.message.contains("sensitive-shaped-synthetic-text"));
        assert!(
            !home.join("quota-called").exists(),
            "{mode} launched a second provider request"
        );
        assert_eq!(fs::read(home.join("auth.json")).unwrap(), raw);
        fs::write(home.join("warmup-mode"), "good").unwrap();
        fs::remove_file(home.join("warmup-called")).unwrap();
        assert_eq!(
            h.warmup(&aliases, &options)
                .results
                .remove(0)
                .error
                .unwrap()
                .code,
            "RECOVERY_REQUIRED"
        );
        assert!(
            !home.join("warmup-called").exists(),
            "uncertain grant was dispatched again"
        );
    }
}

#[test]
fn bounded_warmup_cancels_only_definite_no_dispatch() {
    let tmp = tempdir();
    let h = headless(&tmp);
    let home = h.init_headless_dir("slot").unwrap();
    fs::write(home.join("auth.json"), auth("slot", 89)).unwrap();
    let aliases = ["slot".to_owned()];
    let run = |unknown| {
        h.warmup_with(
            &aliases,
            |_| {
                if unknown {
                    return Err(CoreError::RecoveryRequired(
                        "synthetic unconfirmed process outcome".into(),
                    ));
                }
                crate::process::output_with_stderr_evidenced(
                    &mut Command::new(tmp.path().join("missing")),
                    "synthetic",
                    3,
                )
                .map(|_| ())
            },
            |_, _| panic!("unstarted or failed warmup reached follow-up provider request"),
        )
    };
    for _ in 0..2 {
        let error = run(false).results.remove(0).error.unwrap();
        assert_eq!(error.code, "PREFLIGHT_BLOCKED");
        assert_eq!(
            error.details,
            Some(serde_json::json!({"provider_not_started":true}))
        );
    }
    assert_eq!(
        run(true).results.remove(0).error.unwrap().code,
        "RECOVERY_REQUIRED"
    );
    assert_eq!(
        run(false).results.remove(0).error.unwrap().code,
        "RECOVERY_REQUIRED"
    );
}

#[test]
fn valid_rpc_without_natural_tree_completion_never_clears_grant() {
    let tmp = tempdir();
    let h = headless(&tmp);
    let home = h.init_headless_dir("slot").unwrap();
    let options = QuotaOptions {
        binary: Some(mock_binary(&tmp)),
        timeout_secs: 5,
        ..Default::default()
    };
    fs::write(home.join("auth.json"), auth("slot", 95)).unwrap();
    let request = || {
        h.query_native_with("slot", &home, |actual| {
            quota::query("slot", AccountScope::Headless, actual, &options)
        })
    };
    for _ in 0..2 {
        let row = request().unwrap();
        assert_eq!(row.source, CodexQuotaSource::LiveRpc);
        assert!(row.error.is_none(), "{row:?}");
    }
    fs::write(home.join("quota-helper-fail"), b"synthetic").unwrap();
    let row = request().unwrap();
    assert_ne!(row.source, CodexQuotaSource::LiveRpc);
    assert_eq!(row.error.unwrap().code, "RECOVERY_REQUIRED");
    fs::remove_file(home.join("quota-helper-fail")).unwrap();
    assert!(matches!(request(), Err(CoreError::RecoveryRequired(_))));
}

fn bind_job_entries(
    data: &Path,
    provider: AccountProvider,
    alias: &str,
    home: &Path,
    identity: Option<(Option<&str>, &str)>,
    ids: BTreeSet<String>,
) -> Result<(), CoreError> {
    let owner =
        (provider == AccountProvider::Codex).then(|| parse_auth(&auth(alias, 1)).unwrap().owner());
    if provider == AccountProvider::Codex && !home.join("auth.json").exists() {
        fs::write(home.join("auth.json"), auth(alias, 1)).unwrap();
    }
    bind_job_entries_with_owner(data, provider, alias, home, identity, owner.as_deref(), ids)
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
        assert!(entry.windows.seven_day.is_none()); // malformed 130% is unknown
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
        assert!(entry.windows.seven_day.is_none()); // malformed negative percent is unknown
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
        assert_eq!(quota::definitely_not_dispatched(&entry), !offline);
        assert_eq!(
            entry.error.unwrap().code,
            if offline {
                "COMMAND_FAILED"
            } else {
                "PREFLIGHT_BLOCKED"
            }
        );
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
fn headless_reauthorization_rejects_wrong_identity_and_shared_grant_without_replacing_slot() {
    let tmp = tempdir();
    let desktop = tmp.path().join("desktop-auth");
    fs::create_dir_all(&desktop).unwrap();
    let headless = Headless::new(
        &tmp.path().join("slots"),
        &tmp.path().join("vault"),
        &desktop,
    )
    .unwrap();
    let home = headless.init_headless_dir("test-slot").unwrap();
    let old = auth("same-account", 1);
    fs::write(home.join("auth.json"), &old).unwrap();
    headless.save("test-slot").unwrap();
    let staged =
        |raw: Vec<u8>| move |dir: &Path| crate::vault::atomic_write(&dir.join("auth.json"), &raw);
    assert!(matches!(
        headless.login_with("test-slot", staged(auth("other", 2))),
        Err(CoreError::CredentialInvalid(_))
    ));
    assert_eq!(fs::read(home.join("auth.json")).unwrap(), old);
    let shared = auth("same-account", 2);
    fs::write(desktop.join("auth.json"), &shared).unwrap();
    assert!(matches!(
        headless.login_with("test-slot", staged(shared.clone())),
        Err(CoreError::PreflightBlocked { .. })
    ));
    assert_eq!(fs::read(home.join("auth.json")).unwrap(), old);
    let fresh = auth("same-account", 3);
    headless
        .login_with("test-slot", staged(fresh.clone()))
        .unwrap();
    assert_eq!(fs::read(home.join("auth.json")).unwrap(), fresh);
    assert_eq!(fs::read(desktop.join("auth.json")).unwrap(), shared);
}

#[test]
fn device_auth_native_support_is_explicit_and_never_falls_back() {
    let tmp = tempdir();
    let binary = mock_binary(&tmp);
    let h = headless(&tmp);
    let help = tmp.path().join("device-auth-help");
    let device = tmp.path().join("device-auth-called");
    let browser = tmp.path().join("browser-login-called");
    // A non-exact option must not authorize dispatch of any login.
    fs::write(&help, "  --device-auth-extra\n").unwrap();
    let error = h
        .login("unsupported", Some(&binary), false, true)
        .unwrap_err();
    assert!(matches!(error, CoreError::PreflightBlocked { .. }));
    assert!(error.to_string().contains("--device-auth"));
    assert!(!device.exists() && !browser.exists());
    assert!(h.verify("unsupported").is_err());

    fs::write(&help, "Options:\n      --device-auth\n").unwrap();
    // Native denial is not a reason to launch a second, browser-based flow.
    fs::write(tmp.path().join("device-auth-refused"), b"fixture").unwrap();
    assert!(matches!(
        h.login("refused", Some(&binary), false, true),
        Err(CoreError::LoginProviderExit)
    ));
    assert!(device.exists() && !browser.exists());
    assert!(h.verify("refused").is_err());
    fs::remove_file(tmp.path().join("device-auth-refused")).unwrap();

    let identity = h.login("remote", Some(&binary), false, true).unwrap();
    assert_eq!(identity.account_id, "login");
    assert_eq!(h.verify("remote").unwrap().owner(), identity.owner());
    assert!(!browser.exists());
}

#[test]
fn shared_device_auth_adds_only_the_selected_account_in_private_staging() {
    let fixture = Fixture::new(StateBackend::Json);
    let binary = mock_binary(&fixture.tmp);
    fs::write(
        fixture.tmp.path().join("device-auth-help"),
        "      --device-auth\n",
    )
    .unwrap();
    let current = fs::read(fixture.service.home.join("auth.json")).unwrap();
    let owner = fixture
        .service
        .login_desktop_checked("Remote", true, None, |stage| {
            crate::codex::headless::native_login(&binary, false, stage, true)
        })
        .unwrap();
    assert_eq!(owner, parse_auth(&auth("login", 1)).unwrap().owner());
    assert_eq!(
        fs::read(fixture.service.home.join("auth.json")).unwrap(),
        current
    );
    assert!(fixture.tmp.path().join("device-auth-called").exists());
    assert!(!fixture.tmp.path().join("browser-login-called").exists());
    assert!(matches!(
        fixture
            .service
            .login_desktop_checked("Remote", true, None, |_| panic!(
                "changed selection must not launch"
            )),
        Err(CoreError::PreflightBlocked { .. })
    ));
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
    assert!(tmp.path().join("browser-login-called").is_file());
    assert!(!tmp.path().join("device-auth-called").exists());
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
    let home = launcher.init_headless_dir("slot").unwrap();
    fs::write(home.join("auth.json"), auth("slot", 1)).unwrap();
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
        assert!(
            result.token_persistence_error.is_some(),
            "nonzero provider result preserves its old grant fence"
        );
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
    let renamed_home = launcher.home("renamed").unwrap();
    // The first synthetic nonzero child has an unresolved grant. A copied
    // or renamed stale grant must not launch again; model a new independent
    // authorization from the same account before testing job routing.
    let mut old = Command::new(&binary);
    old.args(["stream", "renamed"]);
    assert!(launcher
        .run_with_output(
            RunTarget::ForJob("new-id"),
            &mut old,
            Vec::new(),
            Vec::new()
        )
        .is_err());
    fs::write(renamed_home.join("auth.json"), auth("slot", 2)).unwrap();
    launch(RunTarget::ForJob("new-id"), "renamed");
    assert!(list_jobs(&data, None)
        .unwrap()
        .bindings
        .iter()
        .all(|job| job.alias == "renamed"));
    fs::write(renamed_home.join("auth.json"), auth("slot", 3)).unwrap();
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
    let home = launcher.init_headless_dir("slot").unwrap();
    fs::write(home.join("auth.json"), auth("slot", 1)).unwrap();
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
        codex_owner: (provider != "agy").then(|| parse_auth(&auth("slot", 1)).unwrap().owner()),
        home_dir: home.into(),
        created_at: "2026-12-11T00:00:00Z".into(),
        resume_command: None,
        restart_hint: None,
    };
    fs::write(home.join("auth.json"), auth("slot", 1)).unwrap();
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
            quota_identity: None,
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
        codex_owner: (provider == AccountProvider::Codex)
            .then(|| parse_auth(&auth(alias, 1)).unwrap().owner()),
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
fn live_job_plan_gates_the_loaded_binding_only_and_offline_plan_never_takes_provider_gate() {
    use acct_protocol::maintenance_cli::CliTool;
    let tmp = tempdir();
    let paths = Paths::from_dirs(tmp.path().to_owned(), tmp.path().join("data"), None, None);
    let binding = |name: &str, provider: AccountProvider| JobBinding {
        job_id: name.into(),
        provider,
        alias: "synthetic-unbound".into(),
        home_dir: String::new(),
        codex_owner: None,
        sub: None,
        credential_id: None,
        created_at: "2026-12-01T00:00:00Z".into(),
        resume_command: None,
        restart_hint: None,
    };
    crate::codex::headless::store_jobs(
        &paths.data_dir,
        &BTreeMap::from([
            (
                "codex-fixture".to_string(),
                binding("codex-fixture", AccountProvider::Codex),
            ),
            (
                "agy-fixture".to_string(),
                binding("agy-fixture", AccountProvider::Agy),
            ),
        ]),
    )
    .unwrap();
    // This fixture owns a fresh profile and its gate files. Do not acquire and
    // drop a temporary shared guard merely to create them: another Linux test
    // can fork while that file description is locked, making the drop transient.
    let gate_dir = tmp.path().join(".loginferry-maintenance");
    crate::vault::create_private_dir(&gate_dir).unwrap();
    let exclusive = |tool: CliTool| {
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(gate_dir.join(format!("{}.lock", tool.as_str())))
            .unwrap();
        file.try_lock().unwrap();
        file
    };
    let codex_gate = exclusive(CliTool::Codex);
    assert!(matches!(
        jobs_resume(&paths, "codex-fixture", false, 1),
        Err(CoreError::PreflightBlocked { .. })
    ));
    // Unbound fixture deliberately has no credential/home, so even the live
    // query path can produce its unavailable plan without launching Codex.
    assert!(jobs_resume(&paths, "codex-fixture", true, 1).is_ok());
    // Release the deliberately held raw lock explicitly before testing the
    // other provider. A parallel child's inherited FD must not extend this
    // fixture-only exclusive lock beyond the assertion that owned it.
    codex_gate.unlock().unwrap();
    drop(codex_gate);
    let agy_gate = exclusive(CliTool::Agy);
    assert!(matches!(
        jobs_resume(&paths, "agy-fixture", false, 1),
        Err(CoreError::PreflightBlocked { .. })
    ));
    let plan = jobs_resume(&paths, "codex-fixture", false, 1).unwrap();
    assert_eq!(plan.provider, AccountProvider::Codex);
    assert!(!plan.slot_available);
    agy_gate.unlock().unwrap();
    drop(agy_gate);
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
    assert!(plan.alternative_alias.is_none());
    assert!(plan.restart_hint.is_none());
    assert!(plan.resume_command.is_empty());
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

#[test]
fn headless_run_and_warmup_refuse_archived_desktop_grant_even_with_changed_owner() {
    let tmp = tempdir();
    let launcher = headless(&tmp);
    let home = launcher.init_headless_dir("slot").unwrap();
    let crypto = crate::vault::PlatformCrypto::default();
    let store = crate::vault::VaultStore::new(&tmp.path().join("data"), &crypto);
    let mut vault = store.load().unwrap();
    let archived = auth("desktop-archived", 1);
    vault.put_account(&archived, "Desktop", false).unwrap();
    store.save(&vault).unwrap();
    let mut other: Value = serde_json::from_slice(&auth("other", 2)).unwrap();
    let archived: Value = serde_json::from_slice(&archived).unwrap();
    other["tokens"]["refresh_token"] = archived["tokens"]["refresh_token"].clone();
    let raw = encode_json(&other).unwrap();
    fs::write(home.join("auth.json"), &raw).unwrap();
    let binary = mock_binary(&tmp);
    assert!(matches!(
        launcher.run(RunTarget::Alias("slot"), true, &[binary.into_os_string()]),
        Err(CoreError::PreflightBlocked { .. })
    ));
    let result = launcher.warmup_with(
        &["slot".into()],
        |_| panic!("shared grant must not warm up"),
        |_, _| panic!("shared grant must not query"),
    );
    assert_eq!(
        result.results[0].error.as_ref().unwrap().code,
        "PREFLIGHT_BLOCKED"
    );
    assert_eq!(fs::read(home.join("auth.json")).unwrap(), raw);
}

#[test]
fn scheduled_usage_requires_the_exact_physical_and_data_slot_lease() {
    use crate::codex::headless::SlotGuard;
    use crate::codex::quota::direct::{scheduled_usage_with, ScheduledUsageFilter};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp = tempdir();
    let launcher = headless(&tmp);
    for alias in ["slot", "other"] {
        let home = launcher.init_headless_dir(alias).unwrap();
        fs::write(home.join("auth.json"), auth(alias, 1)).unwrap();
    }
    // Different data directory but the very same canonical managed home.
    let alternate_data = Headless::new(
        &tmp.path().join("accounts"),
        &tmp.path().join("other-data"),
        &tmp.path().join("desktop"),
    )
    .unwrap();
    let other_root = tempdir();
    let other = headless(&other_root);
    let home = other.init_headless_dir("slot").unwrap();
    fs::write(home.join("auth.json"), auth("slot", 1)).unwrap();

    let calls = AtomicUsize::new(0);
    let read = |headless: &Headless, lease: &SlotGuard| {
        scheduled_usage_with(
            headless,
            ScheduledUsageFilter {
                aliases: &["slot".into()],
                skip: &BTreeSet::new(),
                cursor: "",
                limit: 1,
                already_locked_slot: Some(lease),
            },
            std::time::Duration::from_secs(1),
            |_, _, _| true,
            |url, _, _, _| {
                assert!(url.ends_with("/usage"));
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(serde_json::json!({
                    "rate_limit": {
                        "allowed": true,
                        "primary_window": {"used_percent":20,"limit_window_seconds":18000,"reset_after_seconds":600},
                        "secondary_window": {"used_percent":10,"limit_window_seconds":604800,"reset_after_seconds":20000}
                    }
                }))
            },
        )
    };
    let lease = launcher.slot_lock("slot").unwrap();
    assert!(lease.covers_alias(&launcher, "slot"));
    assert!(!lease.covers_alias(&launcher, "other"));
    assert!(!lease.covers_alias(&alternate_data, "slot"));
    assert!(!lease.covers_alias(&other, "slot"));
    assert!(read(&alternate_data, &lease).is_err());
    assert!(read(&other, &lease).is_err());
    let wrong = launcher.slot_lock("other").unwrap();
    assert!(read(&launcher, &wrong).is_err());
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    let sample = read(&launcher, &lease).unwrap();
    assert_eq!(sample.rows.len(), 1);
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert!(launcher.slot_lock("slot").is_err());
}

#[test]
fn reset_warmup_admission_holds_slot_lock_and_refuses_changed_credential() {
    let tmp = tempdir();
    let launcher = headless(&tmp);
    let home = launcher.init_headless_dir("slot").unwrap();
    let original = auth("owner", 1);
    fs::write(home.join("auth.json"), &original).unwrap();
    let owner = parse_auth(&original).unwrap().owner();
    let result = launcher
        .warmup_reset_with(
            "slot",
            |id, path, slot| {
                assert!(slot.covers_alias(&launcher, "slot"));
                assert_eq!(id, owner);
                assert_eq!(path, crate::journal::home_string(&home));
                assert!(launcher.slot_lock("slot").is_err());
                Ok(false)
            },
            |_| panic!("not admitted"),
            |_, _| panic!("not admitted"),
        )
        .unwrap();
    assert!(result.is_none());
    let result = launcher.warmup_reset_with(
        "slot",
        |_, _, _slot| {
            fs::write(home.join("auth.json"), auth("owner", 2)).unwrap();
            Ok(true)
        },
        |_| panic!("changed login must not run"),
        |_, _| panic!("changed login must not query"),
    );
    assert!(matches!(result, Err(CoreError::PreflightBlocked { .. })));
    let calls = std::cell::Cell::new(0);
    let admitted = launcher
        .warmup_reset_with(
            "slot",
            |_, _, _slot| Ok(true),
            |_| {
                assert!(launcher.slot_lock("slot").is_err());
                calls.set(calls.get() + 1);
                Ok(())
            },
            |alias, path| {
                assert!(launcher.slot_lock("slot").is_err());
                Some(CodexQuotaEntry {
                    alias: alias.into(),
                    quota_identity: Some(owner.clone()),
                    scope: AccountScope::Headless,
                    codex_home: crate::journal::home_string(path),
                    email: None,
                    plan: None,
                    source: CodexQuotaSource::LiveRpc,
                    snapshot_at: None,
                    ordinary_usage_allowed: None,
                    rate_limit_reset_credits: None,
                    windows: Default::default(),
                    fallback_reason: None,
                    error: None,
                })
            },
        )
        .unwrap()
        .unwrap();
    assert!(admitted.error.is_none());
    assert_eq!(calls.get(), 1);
}

#[test]
fn native_quota_duplicate_is_blocked_before_runner() {
    let tmp = tempdir();
    let launcher = headless(&tmp);
    let home = launcher.init_headless_dir("one").unwrap();
    let sibling = launcher.init_headless_dir("two").unwrap();
    let raw = auth("one", 1);
    fs::write(home.join("auth.json"), &raw).unwrap();
    let mut duplicate: Value = serde_json::from_slice(&auth("two", 2)).unwrap();
    let source: Value = serde_json::from_slice(&raw).unwrap();
    duplicate["tokens"]["refresh_token"] = source["tokens"]["refresh_token"].clone();
    fs::write(sibling.join("auth.json"), encode_json(&duplicate).unwrap()).unwrap();
    assert!(matches!(
        launcher.query_native_with("one", &home, |_| panic!(
            "duplicate quota runner must not start"
        )),
        Err(CoreError::PreflightBlocked { .. })
    ));
}

#[test]
fn bound_codex_job_refuses_same_home_changed_or_missing_owner_and_legacy_binding() {
    let tmp = tempdir();
    let launcher = headless(&tmp);
    let home = launcher.init_headless_dir("slot").unwrap();
    let data = tmp.path().join("data");
    let raw = auth("slot", 1);
    fs::write(home.join("auth.json"), &raw).unwrap();
    let owner = parse_auth(&raw).unwrap().owner();
    bind_job_entries_with_owner(
        &data,
        AccountProvider::Codex,
        "slot",
        &home,
        None,
        Some(&owner),
        BTreeSet::from(["bound".into()]),
    )
    .unwrap();
    let bin = mock_binary(&tmp);
    let args = [bin.into_os_string(), OsString::from("noop")];
    assert_eq!(
        launcher
            .run(RunTarget::ForJob("bound"), true, &args)
            .unwrap()
            .exit_code,
        29
    );
    fs::write(home.join("auth.json"), auth("new-owner", 2)).unwrap();
    assert!(matches!(
        launcher.run(RunTarget::ForJob("bound"), true, &args),
        Err(CoreError::PreflightBlocked { .. })
    ));
    fs::remove_file(home.join("auth.json")).unwrap();
    assert!(matches!(
        launcher.run(RunTarget::ForJob("bound"), true, &args),
        Err(CoreError::PreflightBlocked { .. })
    ));
    fs::write(home.join("auth.json"), raw).unwrap();
    let mut jobs = crate::codex::headless::load_jobs(&data).unwrap();
    let entry = jobs.get_mut("bound").unwrap();
    entry.codex_owner = None;
    crate::codex::headless::store_jobs(&data, &jobs).unwrap();
    assert!(matches!(
        launcher.run(RunTarget::ForJob("bound"), true, &args),
        Err(CoreError::PreflightBlocked { .. })
    ));
    assert!(list_jobs(&data, None).unwrap().bindings[0]
        .resume_command
        .is_none());
}

#[test]
fn ownerless_explicit_run_can_execute_but_cannot_bind_cospan_jobs() {
    let tmp = tempdir();
    let launcher = headless(&tmp);
    launcher.init_headless_dir("slot").unwrap();
    let binary = mock_binary(&tmp);
    let mut cmd = Command::new(binary);
    cmd.arg("stderr-stream");
    let result = launcher
        .run_with_output(RunTarget::Alias("slot"), &mut cmd, Vec::new(), Vec::new())
        .unwrap();
    assert_eq!(result.exit_code, 5);
    assert!(result.binding_error.is_some());
    assert!(list_jobs(&tmp.path().join("data"), None)
        .unwrap()
        .bindings
        .is_empty());
}

#[test]
fn managed_headless_native_quota_never_assigns_current_owner_to_rollout_cache() {
    let tmp = tempdir();
    let launcher = headless(&tmp);
    let home = launcher.init_headless_dir("one").unwrap();
    let raw = auth("one", 1);
    fs::write(home.join("auth.json"), &raw).unwrap();
    let row = codex_entry("one", 75.0, "2100-01-01T00:00:00Z", 60);
    let cached = launcher
        .query_native_with("one", &home, |_| row.clone())
        .unwrap();
    assert_eq!(cached.source, CodexQuotaSource::RolloutCache);
    assert!(cached.quota_identity.is_none());
    assert_eq!(cached.error.unwrap().code, "RECOVERY_REQUIRED");
    assert!(launcher
        .query_native_with("one", &home, |_| panic!("cache is not live completion"))
        .is_err());
    fs::write(home.join("auth.json"), auth("one", 2)).unwrap();
    let live = launcher
        .query_native_with("one", &home, |_| CodexQuotaEntry {
            source: CodexQuotaSource::LiveRpc,
            ..row
        })
        .unwrap();
    assert_eq!(live.quota_identity, Some(parse_auth(&raw).unwrap().owner()));
}

#[test]
fn managed_codex_quota_uses_same_grant_lock_across_distinct_data_and_home_roots() {
    let d = tempdir();
    let other = Headless::new(
        &d.path().join("accounts-alt"),
        &d.path().join("data-alt"),
        &d.path().join("desktop-alt"),
    )
    .unwrap();
    let first = headless(&d);
    let a = first.init_headless_dir("slot").unwrap();
    let b = other.init_headless_dir("copy").unwrap();
    let raw = auth("fixture-owner", 1);
    fs::write(a.join("auth.json"), &raw).unwrap();
    fs::write(b.join("auth.json"), &raw).unwrap();
    let mut row = codex_entry("slot", 75.0, "2100-01-01T00:00:00Z", 60);
    row.source = CodexQuotaSource::LiveRpc;
    first
        .query_native_with("slot", &a, |actual| {
            assert!(other
                .query_native_with("copy", &b, |_| panic!(
                    "same grant reached another managed invocation"
                ))
                .is_err());
            assert_eq!(actual, &a);
            fs::write(a.join("auth.json"), auth("fixture-owner", 2)).unwrap();
            row.clone()
        })
        .unwrap();
    // The native provider rotated the first profile. A stale copied grant
    // cannot be dispatched later, even after the original process/lock exits.
    assert!(other
        .query_native_with("copy", &b, |_| panic!("superseded grant reused"))
        .is_err());
    assert!(first.query_native_with("slot", &a, |_| row.clone()).is_ok());
}

#[test]
fn uncertain_managed_codex_native_read_fences_previous_grant_without_faking_success() {
    let d = tempdir();
    let first = headless(&d);
    let a = first.init_headless_dir("slot").unwrap();
    fs::write(a.join("auth.json"), auth("fixture-owner", 1)).unwrap();
    let mut cached = codex_entry("slot", 75.0, "2100-01-01T00:00:00Z", 60);
    cached.fallback_reason = Some("synthetic native response lost".into());
    let actual = first
        .query_native_with("slot", &a, |_| cached.clone())
        .unwrap();
    assert_eq!(actual.error.unwrap().code, "RECOVERY_REQUIRED");
    assert!(first
        .query_native_with("slot", &a, |_| panic!("uncertain grant reused"))
        .is_err());
}

#[test]
fn direct_known_no_spawn_clears_only_this_use_and_nonzero_child_fences_old_grant() {
    let d = tempdir();
    let other = Headless::new(
        &d.path().join("alt-accounts"),
        &d.path().join("alt-data"),
        &d.path().join("alt-desktop"),
    )
    .unwrap();
    let first = headless(&d);
    let a = first.init_headless_dir("slot").unwrap();
    let b = other.init_headless_dir("copy").unwrap();
    let raw = auth("fixture-owner", 1);
    fs::write(a.join("auth.json"), &raw).unwrap();
    fs::write(b.join("auth.json"), &raw).unwrap();
    let missing = d.path().join("missing-fixture-executable").into_os_string();
    assert!(first
        .run(RunTarget::Alias("slot"), true, &[missing])
        .is_err());
    let mut row = codex_entry("copy", 75.0, "2100-01-01T00:00:00Z", 60);
    row.source = CodexQuotaSource::LiveRpc;
    assert!(other.query_native_with("copy", &b, |_| row.clone()).is_ok());
    let command = mock_binary(&d);
    let result = first
        .run(
            RunTarget::Alias("slot"),
            true,
            &[command.into_os_string(), OsString::from("noop")],
        )
        .unwrap();
    assert_ne!(result.exit_code, 0);
    assert!(result.token_persistence_error.is_some());
    assert!(other
        .query_native_with("copy", &b, |_| panic!(
            "nonzero prior child permits no stale grant request"
        ))
        .is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn wrapped_run_preserves_root_exit_but_fences_grant_on_observed_descendant_failure() {
    // A real shell wrapper emits a successful root exit while an adopted
    // synthetic descendant exits later. No original provider is invoked.
    let d = tempdir();
    let managed = headless(&d);
    for (alias, no_job_bind) in [("plain", true), ("capture", false)] {
        let home = managed.init_headless_dir(alias).unwrap();
        fs::write(home.join("auth.json"), auth(alias, 1)).unwrap();
        let call = |code: i32| {
            managed.run(
                RunTarget::Alias(alias),
                no_job_bind,
                &[
                    OsString::from("/bin/sh"),
                    OsString::from("-c"),
                    OsString::from(format!(
                        "(/bin/sleep 0.2; exit {code}) >/dev/null 2>&1 & exit 0"
                    )),
                ],
            )
        };
        let good = call(0).unwrap();
        assert_eq!(good.exit_code, 0);
        assert!(good.token_persistence_error.is_none());
        let bad = call(23).unwrap();
        assert_eq!(bad.exit_code, 0, "preserve the caller's root exit contract");
        assert!(bad.token_persistence_error.is_some());
        assert!(
            call(0).is_err(),
            "the uncertain prior grant must remain fenced"
        );
    }
}
