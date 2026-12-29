use super::*;
use std::{
    io::{Read, Write},
    net::Shutdown,
};
use tempfile::TempDir;

fn fixture() -> (TempDir, Paths) {
    let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = Paths::from_dirs(tmp.path().join("home"), tmp.path().join("data"), None, None);
    (tmp, paths)
}

fn call(
    state: &mut Session,
    paths: &Paths,
    route: &str,
    token: &str,
    data: Value,
) -> Result<Value, Response> {
    state.api(
        paths,
        Request {
            route: format!("/api/{route}"),
            token: token.into(),
            body: data.to_string().into_bytes(),
        },
    )
}

fn paired(paths: &Paths) -> (Session, String) {
    paired_mode(paths, false)
}

fn paired_mode(paths: &Paths, host_overview: bool) -> (Session, String) {
    let (mut state, code) = Session::new(host_overview).unwrap();
    let pair = json!({"code":code});
    let result = call(&mut state, paths, "pair", "", pair.clone())
        .ok()
        .unwrap();
    assert!(call(&mut state, paths, "pair", "", pair).is_err());
    assert_eq!(result["host_overview"], host_overview);
    let token = result["session"].as_str().unwrap().to_owned();
    assert_eq!(token.len(), 64);
    assert!(call(&mut state, paths, "status", "", json!({})).is_err());
    (state, token)
}

#[test]
fn pairing_is_one_time_and_session_and_attempts_are_bounded() {
    let (_temp, paths) = fixture();
    let (mut state, token) = paired(&paths);
    assert!(call(
        &mut state,
        &paths,
        "status",
        &token,
        json!({"command":"not-supported"})
    )
    .is_err());
    state.deadline = Instant::now();
    assert!(call(&mut state, &paths, "status", &token, json!({})).is_err());
    let (mut state, code) = Session::new(false).unwrap();
    for _ in 0..5 {
        assert!(call(&mut state, &paths, "pair", "", json!({"code":"wrong"})).is_err());
    }
    assert!(call(&mut state, &paths, "pair", "", json!({"code":code})).is_err());
    let (mut state, token) = paired(&paths);
    assert!(call(&mut state, &paths, "end", &token, json!({})).is_ok());
    assert!(call(&mut state, &paths, "end", &token, json!({})).is_err());
}

#[cfg(unix)]
#[test]
fn headless_switch_is_explicit_bound_to_the_same_identity_and_single_use() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use std::fs;
    let (_temp, paths) = fixture();
    let home = paths.codex_accounts_root.join("sample");
    fs::create_dir_all(&home).unwrap();
    let replace = |account: &str| {
        let jwt=URL_SAFE_NO_PAD.encode(json!({"email":"private@example.test","https://api.openai.com/auth":{"chatgpt_user_id":"synthetic"}}).to_string());
        let auth = json!({"tokens":{"id_token":format!("header.{jwt}.signature"),"account_id":account,
            "access_token":"fixture-access","refresh_token":"fixture-refresh"}});
        fs::write(home.join("auth.json"), auth.to_string()).unwrap();
    };
    replace("first");
    let (mut state, token) = paired(&paths);
    let mut request = |route: &str, data| call(&mut state, &paths, route, &token, data).ok();
    let status = request("status", json!({})).unwrap();
    for secret in [
        "private@example.test",
        "fixture-access",
        "fixture-refresh",
        "codex_home",
        "account_id",
        "/tmp",
    ] {
        assert!(!status.to_string().contains(secret));
    }
    let id = &status["accounts"][0]["id"];
    let target = paths.data_dir.join("headless-default.json");
    assert!(request("prepare", json!({"id":"sample"})).is_none());
    assert!(request("quota", json!({"id":"sample","path":"not-supported"})).is_none());
    let prepare = request("prepare", json!({"id":id})).unwrap();
    assert!(!target.exists());
    assert!(request(
        "switch",
        json!({"id":"different","ticket":prepare["ticket"]})
    )
    .is_none());
    assert!(request("switch", json!({"id":id,"ticket":prepare["ticket"]})).is_none());
    let prepare = request("prepare", json!({"id":id})).unwrap();
    replace("second");
    assert!(request("switch", json!({"id":id,"ticket":prepare["ticket"]})).is_none());
    assert!(!target.exists());
    let status = request("status", json!({})).unwrap();
    let id = &status["accounts"][0]["id"];
    let prepare = request("prepare", json!({"id":id})).unwrap();
    // The ticket is prepared before maintenance starts, but commit must
    // reacquire its exact provider gate. No write and no ticket replay.
    use acct_protocol::maintenance_cli::CliTool;
    let selected = crate::fixture_gate(&paths, CliTool::Codex, true).unwrap();
    assert!(request("switch", json!({"id":id,"ticket":prepare["ticket"]})).is_none());
    assert!(!target.exists());
    drop(selected);
    assert!(request("switch", json!({"id":id,"ticket":prepare["ticket"]})).is_none());
    let status = request("status", json!({})).unwrap();
    let id = &status["accounts"][0]["id"];
    // AGY maintenance cannot prevent a Codex-only prepare or commit.
    let _unrelated = crate::fixture_gate(&paths, CliTool::Agy, true).unwrap();
    let prepare = request("prepare", json!({"id":id})).unwrap();
    let confirm = json!({"id":id,"ticket":prepare["ticket"]});
    assert_eq!(
        request("switch", confirm.clone()).unwrap()["switched"],
        true
    );
    assert_eq!(fs::read_to_string(&target).unwrap().trim(), "\"sample\"");
    assert!(request("switch", confirm).is_none());
    assert_eq!(
        request("status", json!({})).unwrap()["accounts"][0]["active"],
        true
    );
}

#[test]
fn serves_the_mobile_page_and_accepts_split_requests_only_on_its_origin() {
    let (_temp, paths) = fixture();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let (session, code) = Session::new(false).unwrap();
    let server = Server {
        host: host.clone(),
        paths,
        state: Mutex::new(session),
    };
    let worker = thread::spawn(move || server.serve(listener).unwrap());
    let http = |route: &str, body: &str, token: &str| {
        let request = if body.is_empty() {
            format!("GET {route} HTTP/1.1\r\nHost: {host}\r\n\r\n")
        } else {
            format!(
                "POST {route} HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Acct-Session: {token}\r\n\r\n",
                body.len()
            )
        };
        let mut stream = TcpStream::connect(&host).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        stream.write_all(body.as_bytes()).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).unwrap();
        reply
    };
    let page = http("/", "", "");
    assert!(page.contains("200 OK"));
    assert!(page.contains("Cache-Control: no-store"));
    assert!(page.contains("frame-ancestors 'none'"));
    assert!(!page.contains(&code));
    assert!(http("/api/status", "{}", "").contains("401 Unauthorized"));
    assert!(http("/api/host-overview", "{}", "").contains("401 Unauthorized"));
    let pair = http("/api/pair", &json!({"code":code}).to_string(), "");
    let response: Value = serde_json::from_str(pair.split_once("\r\n\r\n").unwrap().1).unwrap();
    let token = response["session"].as_str().unwrap();
    assert_eq!(response["host_overview"], false);
    assert!(http("/api/host-overview", "{}", token).contains("404 Not Found"));
    assert!(http("/api/host-overview", "", token).contains("404 Not Found"));
    assert!(http("/api/host-revoke", "{}", token).contains("404 Not Found"));
    assert!(http("/api/end", "{}", token).contains("200 OK"));
    worker.join().unwrap();
}

fn error_wire(response: Response) -> String {
    let mut out = Vec::new();
    response.write(&mut out).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn host_mode_is_explicit_authenticated_and_does_not_initialize_missing_host() {
    let (_temp, paths) = fixture();
    let (mut state, _) = Session::new(true).unwrap();
    assert!(error_wire(
        call(&mut state, &paths, "host-overview", "", json!({}))
            .err()
            .unwrap()
    )
    .contains("401 Unauthorized"));
    let (mut state, token) = paired_mode(&paths, true);
    assert!(error_wire(
        call(
            &mut state,
            &paths,
            "host-overview",
            &token,
            json!({"device_id":"fake"})
        )
        .err()
        .unwrap()
    )
    .contains("400 Bad Request"));
    let wire = error_wire(
        call(&mut state, &paths, "host-overview", &token, json!({}))
            .err()
            .unwrap(),
    );
    assert!(wire.contains("503 Service Unavailable"));
    assert!(wire.contains("host_not_initialized"));
    assert!(!paths.data_dir.join("peer-host").exists());
    assert!(!paths.data_dir.exists());
    state.deadline = Instant::now();
    assert!(error_wire(
        call(&mut state, &paths, "host-overview", &token, json!({}))
            .err()
            .unwrap()
    )
    .contains("410 Gone"));
}

#[test]
fn host_overview_uses_real_loopback_enrollment_and_heartbeat_without_remote_operations() {
    use acct_peer::{
        Agent, AgentSnapshot, Host, PeerAccount, PeerActivity, PeerActivityState, PeerErrorCode,
        PeerHarness, PeerProvider, PeerScope, ProviderError,
    };
    use std::fs;
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Running {
        stop: Arc<AtomicBool>,
        thread: Option<thread::JoinHandle<acct_peer::Result<()>>>,
    }
    impl Drop for Running {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(job) = self.thread.take() {
                job.join().unwrap().unwrap();
            }
        }
    }
    let (temp, paths) = fixture();
    fs::create_dir_all(&paths.data_dir).unwrap();
    let host = Host::init(
        &paths.data_dir.join("peer-host"),
        "synthetic-host",
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let online = Agent::init(&temp.path().join("online")).unwrap();
    let pending = Agent::init(&temp.path().join("pending")).unwrap();
    let silent = Agent::init(&temp.path().join("silent")).unwrap();
    let id = online.identity().unwrap();
    let invitation = host
        .invite(&id, "synthetic-reported", Duration::from_secs(60))
        .unwrap();
    let pending_invite = host
        .invite(
            &pending.identity().unwrap(),
            "synthetic-invited-not-paired",
            Duration::from_secs(60),
        )
        .unwrap();
    let silent_invite = host
        .invite(
            &silent.identity().unwrap(),
            "synthetic-no-report",
            Duration::from_secs(60),
        )
        .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (host2, stop2) = (host.clone(), Arc::clone(&stop));
    let running = Running {
        stop,
        thread: Some(thread::spawn(move || host2.run(&stop2))),
    };
    let until = Instant::now() + Duration::from_secs(5);
    while !host.overview().is_ok_and(|overview| overview.running) {
        assert!(Instant::now() < until, "synthetic Host startup timed out");
        thread::sleep(Duration::from_millis(10));
    }
    let joined = online.join(&invitation).unwrap();
    silent.join(&silent_invite).unwrap();
    let snapshot = AgentSnapshot {
        os: "windows".into(),
        arch: "x86_64".into(),
        acct_version: "0.4.0".into(),
        activities: vec![PeerActivity {
            harness: PeerHarness::Pi,
            state: PeerActivityState::ProcessPresent,
            process_count: Some(2),
            managed_busy: None,
        }],
        accounts: vec![PeerAccount {
            provider: PeerProvider::Agy,
            scope: PeerScope::Desktop,
            alias: "<img src=x onerror=alert(1)>".into(),
            active: true,
            project_id: Some("fixture-project".into()),
            project_name: Some("Synthetic note".into()),
            location: Some("eu".into()),
        }],
        provider_errors: vec![ProviderError {
            provider: PeerProvider::Codex,
            code: PeerErrorCode::Blocked,
        }],
    };
    let heartbeat = online.poll(snapshot).unwrap();
    // Read-only Host status and the paired session remain available even
    // during maintenance of both providers. These are synthetic gates.
    use acct_protocol::maintenance_cli::CliTool;
    let _codex_maintenance = crate::fixture_gate(&paths, CliTool::Codex, true).unwrap();
    let _agy_maintenance = crate::fixture_gate(&paths, CliTool::Agy, true).unwrap();
    let (mut state, token) = paired_mode(&paths, true);
    let read = |state: &mut Session| {
        call(state, &paths, "host-overview", &token, json!({}))
            .ok()
            .unwrap()
    };
    let data = read(&mut state);
    assert_eq!(data["name"], "synthetic-host");
    assert_eq!(data["running"], true);
    assert_eq!(data["devices"].as_array().unwrap().len(), 2);
    let reported = data["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "synthetic-reported")
        .unwrap();
    let quiet = data["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "synthetic-no-report")
        .unwrap();
    assert_eq!(reported["online"], true);
    assert_eq!(reported["last_seen"], heartbeat.received_at);
    assert_eq!(
        reported["snapshot"]["accounts"][0]["alias"],
        "[隐藏别名 #1]"
    );
    assert_eq!(
        reported["snapshot"]["accounts"][0]["project_name"],
        acct_peer::HIDDEN_PROJECT_NAME
    );
    assert_eq!(reported["snapshot"]["privacy"]["hidden_aliases"], 1);
    assert_eq!(reported["snapshot"]["accounts"][0]["location"], "eu");
    assert_eq!(
        reported["snapshot"]["provider_errors"][0]["code"],
        "blocked"
    );
    assert_eq!(reported["snapshot"]["activities"][0]["harness"], "pi");
    assert_eq!(
        reported["snapshot"]["activities"][0]["state"],
        "process_present"
    );
    assert!(reported["snapshot"]["activities"][0]["managed_busy"].is_null());
    assert_eq!(quiet["online"], false);
    assert!(quiet["snapshot"].is_null());
    let body = data.to_string();
    assert!(!body.contains("Synthetic note"));
    assert!(!body.contains("onerror"));
    for secret in [
        &invitation.secret,
        &pending_invite.secret,
        &silent_invite.secret,
        &id,
        &joined.client_fingerprint,
        &invitation.host_fingerprint,
        &invitation.host_ca_der,
    ] {
        assert!(!body.contains(secret));
    }
    assert!(!body.contains("synthetic-invited-not-paired"));
    // The server creates no local operation rows for peers.
    assert!(call(&mut state, &paths, "prepare", &token, json!({"id":id})).is_err());
    assert!(call(
        &mut state,
        &paths,
        "host-revoke",
        &token,
        json!({"device_id":id})
    )
    .is_err());
    let (mut local, local_token) = paired(&paths);
    assert!(error_wire(
        call(&mut local, &paths, "host-overview", &local_token, json!({}))
            .err()
            .unwrap()
    )
    .contains("404 Not Found"));
    drop(running);
    let offline = read(&mut state);
    assert_eq!(offline["running"], false);
    let reported = offline["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "synthetic-reported")
        .unwrap();
    assert_eq!(reported["online"], false);
    assert!(reported["snapshot"].is_object());
    host.revoke(&id).unwrap();
    let revoked = read(&mut state);
    let reported = revoked["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "synthetic-reported")
        .unwrap();
    assert_eq!(reported["revoked"], true);
    assert_eq!(reported["online"], false);
    assert!(reported["snapshot"].is_null());
}
