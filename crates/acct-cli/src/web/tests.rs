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
    let (mut state, code) = Session::new().unwrap();
    let pair = json!({"code":code});
    let result = call(&mut state, paths, "pair", "", pair.clone())
        .ok()
        .unwrap();
    assert!(call(&mut state, paths, "pair", "", pair).is_err());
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
    let (mut state, code) = Session::new().unwrap();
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
    let (session, code) = Session::new().unwrap();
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
            format!("POST {route} HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Acct-Session: {token}\r\n\r\n",body.len())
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
    let pair = http("/api/pair", &json!({"code":code}).to_string(), "");
    let response: Value = serde_json::from_str(pair.split_once("\r\n\r\n").unwrap().1).unwrap();
    let token = response["session"].as_str().unwrap();
    assert!(http("/api/end", "{}", token).contains("200 OK"));
    worker.join().unwrap();
}
