use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    thread,
};

use serde_json::json;

use super::*;

const KEY: &str = "fake-magpie-bearer-73412";

#[test]
fn gateway_url_policy() {
    for allowed in [
        "https://example.com/v1",
        "http://localhost:8000",
        "http://[::1]/v1",
        "http://127.2.3.4",
        "http://10.20.30.40/v1/",
        "http://172.16.0.1",
        "http://172.31.0.1",
        "http://192.168.2.3",
        "http://100.64.0.1",
        "http://100.127.0.1",
    ] {
        assert!(validate_base(allowed).is_ok(), "{allowed}");
    }
    for denied in [
        "http://example.com",
        "http://[fc00::1]",
        "http://localhost.example.com",
        "http://11.20.30.40",
        "http://172.15.0.1",
        "http://172.32.0.1",
        "http://100.128.0.1",
        "https://user:pass@example.com",
        "https://@example.com",
        "ftp://10.0.0.1",
        "garbage",
    ] {
        assert!(validate_base(denied).is_err(), "{denied}");
    }
}

fn config(dir: &Path, base: &str) -> Config {
    fs::write(
        dir.join("models.json"),
        json!({"providers":{"magpie":{"baseUrl":base}}}).to_string(),
    )
    .unwrap();
    fs::write(
        dir.join("auth.json"),
        json!({"magpie":{"key":KEY}}).to_string(),
    )
    .unwrap();
    Config::load(dir).unwrap()
}

#[test]
fn config_and_overlay_preserve_link_preflight_errors() {
    use crate::{magpie::overlay, paths::Paths};
    use acct_protocol::ExitCode;

    let dir = tempfile::TempDir::new_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let pi = dir.path().join("pi");
    fs::create_dir(&pi).unwrap();
    let link = dir.path().join("linked");
    #[cfg(windows)]
    assert!(std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/j"])
        .arg(&link)
        .arg(&pi)
        .output()
        .unwrap()
        .status
        .success());
    #[cfg(unix)]
    std::os::unix::fs::symlink(&pi, &link).unwrap();

    let missing = Config::load(&pi).err().unwrap();
    assert!(matches!(missing, CoreError::InvalidConfig(_)));
    let paths = Paths::from_dirs(
        dir.path().into(),
        dir.path().join("data"),
        None,
        Some(link.join("annotations.toml")),
    );
    let mut linked_data = paths.clone();
    linked_data.data_dir = link.clone();
    let mut linked_pi = paths.clone();
    linked_pi.pi_agent_dir = link.clone();
    for error in [
        Config::load(&link).err().unwrap(),
        Config::load_all(&linked_data).err().unwrap(),
        Config::load_all(&linked_pi).err().unwrap(),
        overlay::read(&paths).unwrap_err(),
    ] {
        assert!(matches!(error, CoreError::PreflightBlocked { .. }));
        assert_eq!(error.exit_code(), ExitCode::PreflightBlocked);
    }
    #[cfg(windows)]
    fs::remove_dir(link).unwrap();
}

fn gateway_paths(dir: &Path) -> Paths {
    let paths = Paths::from_dirs(dir.into(), dir.join("data"), None, None);
    fs::create_dir_all(&paths.data_dir).unwrap();
    fs::create_dir_all(&paths.pi_agent_dir).unwrap();
    paths
}

#[test]
fn gateway_file_merges_normalized_duplicates_and_preserves_metadata() {
    let dir = tempfile::TempDir::new_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = gateway_paths(dir.path());
    config(&paths.pi_agent_dir, "http://10.1.0.50:80/v1/");
    fs::write(
        paths.data_dir.join("magpie-gateways.toml"),
        format!(
            r#"
[[gateways]]
url = "HTTP://10.1.0.50/v1///?source=one#ignore"
[[gateways]]
url = "http://10.1.0.50/v1"
name = "Office"
[[gateways]]
url = "HTTPS://{KEY}.EXAMPLE.COM:443/v1/"
api_key = "printable key"
name = "Cloud {KEY}"
"#
        ),
    )
    .unwrap();
    let gateways = Config::load_all(&paths).unwrap();
    assert_eq!(gateways.len(), 2);
    assert_eq!(gateways[0].gateway(), "http://10.1.0.50/v1");
    assert_eq!(gateways[0].gateway_name().as_deref(), Some("Office"));
    assert_eq!(gateways[0].key.as_deref(), Some(KEY));
    assert_eq!(
        gateways[1].gateway(),
        format!("https://{KEY}.example.com/v1")
    );
    assert_eq!(
        gateways[1].gateway_name().as_deref(),
        Some("Cloud [hidden]")
    );
    assert_eq!(gateways[1].key.as_deref(), Some("printable key"));
}

#[test]
fn gateway_file_rejects_invalid_config_without_exposing_values() {
    let dir = tempfile::TempDir::new_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = gateway_paths(dir.path());
    let file = paths.data_dir.join("magpie-gateways.toml");
    for contents in [
        format!("[[gateways]]\napi_key = \"{KEY}\""),
        format!("[[gateways]]\nurl = \"https://{KEY}@example.com/v1\""),
        format!("[[gateways]]\nurl = \"http://example.com/v1\"\napi_key = \"{KEY}\""),
        format!("[[gateways]]\nurl = \"https://example.com/v1\"\napi_key = \"{KEY}\\n\""),
        format!("[[gateways]]\nurl = \"https://example.com/v1\"\napi_key = \"{KEY}é\""),
        format!("[[gateways]]\napi_key = \"{KEY}"),
    ] {
        fs::write(&file, contents).unwrap();
        let error = Config::load_all(&paths).err().unwrap();
        assert!(matches!(error, CoreError::InvalidConfig(_)));
        assert!(!error.to_string().contains(KEY));
    }
}

#[test]
fn pi_without_magpie_is_optional_but_partial_configuration_is_invalid() {
    let dir = tempfile::TempDir::new_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = gateway_paths(dir.path());
    fs::write(
        paths.pi_agent_dir.join("models.json"),
        r#"{"providers":{"other":{"baseUrl":"https://example.com"}}}"#,
    )
    .unwrap();
    assert!(Config::load_all(&paths).unwrap().is_empty());
    fs::write(paths.pi_agent_dir.join("auth.json"), r#"{"other":{}}"#).unwrap();
    assert!(Config::load_all(&paths).unwrap().is_empty());

    fs::write(paths.pi_agent_dir.join("auth.json"), r#"{"magpie":{}}"#).unwrap();
    assert!(matches!(
        Config::load_all(&paths),
        Err(CoreError::InvalidConfig(_))
    ));
    fs::write(
        paths.pi_agent_dir.join("models.json"),
        r#"{"providers":{"magpie":{"baseUrl":"http://localhost:3000/v1"}}}"#,
    )
    .unwrap();
    assert!(matches!(
        Config::load_all(&paths),
        Err(CoreError::InvalidConfig(_))
    ));
}

#[test]
fn magpie_quota_queries_each_gateway_and_omits_auth_for_keyless_entries() {
    use crate::app::{quota, quota_for_gateways, status_fixture, QuotaScope, QuotaTarget};
    use acct_protocol::ExitCode;

    let dir = tempfile::TempDir::new_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = gateway_paths(dir.path());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    fs::write(
        paths.data_dir.join("magpie-gateways.toml"),
        format!(
            r#"
[[gateways]]
url = "http://{addr}/private"
name = "Private"
api_key = "{KEY}"
[[gateways]]
url = "http://{addr}/public"
name = "Public"
[[gateways]]
url = "http://{addr}/empty"
api_key = ""
"#
        ),
    )
    .unwrap();
    fs::write(
        paths.data_dir.join("magpie-annotations.toml"),
        format!("[[annotations]]\nmodel = \"example\"\nmultiplier = \"1x\"\nnote = \"{KEY}\""),
    )
    .unwrap();

    let status = status_fixture(&paths).unwrap().providers.magpie;
    assert_eq!(status.configured, Some(true));
    assert_eq!(status.gateways.len(), 3);
    assert_eq!(status.gateway.as_ref(), Some(&status.gateways[0].url));
    assert_eq!(status.gateways[1].name.as_deref(), Some("Public"));

    let server = thread::spawn(move || {
        for gateways in [&["private", "public", "empty"][..], &["public", "empty"]] {
            let mut pending = gateways
                .iter()
                .map(|&gateway| (gateway, "magpie/quotas"))
                .collect::<std::collections::BTreeMap<_, _>>();
            while !pending.is_empty() {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let headers: Vec<_> = BufReader::new(&stream)
                    .lines()
                    .map(Result::unwrap)
                    .take_while(|line| !line.is_empty())
                    .collect();
                let path = headers[0]
                    .strip_prefix("GET /")
                    .unwrap()
                    .strip_suffix(" HTTP/1.1")
                    .unwrap();
                let (gateway, endpoint) = path.split_once('/').unwrap();
                let (key, expected) = pending.remove_entry(gateway).unwrap();
                assert_eq!(endpoint, expected);
                if endpoint == "magpie/quotas" {
                    pending.insert(key, "models");
                }
                let auth = headers
                    .iter()
                    .find_map(|line| line.strip_prefix("authorization: "));
                if gateway == "private" {
                    assert_eq!(auth, Some(format!("Bearer {KEY}").as_str()));
                } else {
                    assert_eq!(auth, None);
                }
                let body = if endpoint == "models" {
                    json!({"data": [{"id": format!("{gateway} {KEY}")}]})
                } else {
                    json!({"data": []})
                }
                .to_string();
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        }
    });
    let (data, code, _, _) =
        quota(&paths, QuotaTarget::Magpie, &[], QuotaScope::All, false, 3).unwrap();
    assert_eq!(code, ExitCode::Success);
    assert_eq!(data.magpie.as_ref(), data.magpie_gateways.first());
    assert_eq!(data.magpie_gateways.len(), 3);
    assert_eq!(
        data.magpie_gateways[1].gateway_name.as_deref(),
        Some("Public")
    );
    assert_eq!(data.magpie_gateways[2].models, ["empty [hidden]"]);
    assert_eq!(
        data.magpie_gateways[1].annotations[0].note.as_deref(),
        Some("[hidden]")
    );
    assert!(!serde_json::to_string(&data).unwrap().contains(KEY));

    let (selected, code, _, _) = quota_for_gateways(
        &paths,
        QuotaTarget::Magpie,
        &[],
        QuotaScope::All,
        false,
        3,
        &[
            format!("HTTP://{addr}/empty/#fragment"),
            format!("http://{addr}/public///?source=filter"),
        ],
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(code, ExitCode::Success);
    assert_eq!(selected.magpie_gateways, data.magpie_gateways[1..]);
    assert_eq!(selected.magpie.as_ref(), selected.magpie_gateways.first());
}

#[test]
fn magpie_quota_budget_stops_models_and_later_gateways_after_a_timeout() {
    use crate::app::{quota, QuotaScope, QuotaTarget};
    use acct_protocol::ExitCode;

    let dir = tempfile::TempDir::new_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = gateway_paths(dir.path());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    fs::write(
        paths.data_dir.join("magpie-gateways.toml"),
        (0..=crate::parallel::LIMIT)
            .map(|index| format!("[[gateways]]\nurl = \"http://{addr}/{index}\"\n"))
            .collect::<String>(),
    )
    .unwrap();
    // Retain every accepted connection without replying. The queued gateway
    // must not get a fresh budget after the first wave times out.
    let (data, code, _, _) =
        quota(&paths, QuotaTarget::Magpie, &[], QuotaScope::All, false, 1).unwrap();
    assert_eq!(code, ExitCode::GeneralError);
    assert_eq!(data.magpie_gateways.len(), crate::parallel::LIMIT + 1);
    for result in &data.magpie_gateways[..crate::parallel::LIMIT] {
        assert!(result.error.as_ref().unwrap().message.contains("timed out"));
    }
    assert!(data
        .magpie_gateways
        .last()
        .unwrap()
        .error
        .as_ref()
        .unwrap()
        .message
        .contains("budget exhausted"));
    listener.set_nonblocking(true).unwrap();
    let mut requests = Vec::new();
    for _ in 0..crate::parallel::LIMIT {
        let (stream, _) = listener.accept().unwrap();
        requests.push(BufReader::new(stream).lines().next().unwrap().unwrap());
    }
    requests.sort();
    assert_eq!(
        requests,
        (0..crate::parallel::LIMIT)
            .map(|index| format!("GET /{index}/magpie/quotas HTTP/1.1"))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn reads_live_windows_and_models_with_redaction() {
    let dir = tempfile::TempDir::new_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let config = config(dir.path(), &format!("http://{addr}/v1///"));
    let server = thread::spawn(move || {
        for (path, body) in [
            (
                "/v1/magpie/quotas",
                json!({"data":[
                    {"provider":"workbuddy","name":format!("pool {KEY}"),"kind":"pool","plan":"standard",
                     "readAt":"2026-12-10T00:00:00Z","windows":[
                        {"name":"daily","amount":"5000000","limit":100000000,"remaining":95000000,"unit":"tokens",
                         "resets_at":"2026-12-11T00:00:00Z"},
                        {"name":"secondary","used":12.5,"limit":100,"aside":true,"display":format!("Bearer {KEY}\rnext")},
                        {"limit":"NaN"}, null]},
                    {"provider":"broken","error":format!("Authorization: Bearer {KEY}")}
                ]}),
            ),
            (
                "/v1/models",
                json!({"data":[{"id":"auto/example"},{"id":KEY}]}),
            ),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let headers: Vec<_> = BufReader::new(&stream)
                .lines()
                .map(Result::unwrap)
                .take_while(|line| !line.is_empty())
                .collect();
            assert_eq!(headers[0], format!("GET {path} HTTP/1.1"));
            assert!(headers.contains(&format!("authorization: Bearer {KEY}")));
            assert!(headers
                .iter()
                .any(|line| line.eq_ignore_ascii_case("accept: application/json")));
            let body = body.to_string();
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        }
    });
    assert_eq!(config.gateway(), format!("http://{addr}/v1"));
    let client = config.client(3);
    let quotas = client.quotas().unwrap();
    let models = client.models().unwrap();
    server.join().unwrap();
    assert_eq!(models, ["auto/example", "[hidden]"]);
    let first = &quotas[0];
    assert_eq!(first.name, "pool [hidden]");
    assert_eq!(first.read_at.as_deref(), Some("2026-12-10T00:00:00Z"));
    assert_eq!(first.windows.len(), 2);
    let primary = &first.windows[0];
    assert_eq!(primary.used.as_ref().unwrap().as_u64(), Some(5_000_000));
    assert_eq!(primary.display, "95000000 / 100000000");
    assert!(!primary.aside);
    assert!(first.windows[1].aside);
    assert!(quotas[1].error.is_some());
    assert!(!serde_json::to_string(&quotas).unwrap().contains(KEY));
}

#[test]
fn redirects_are_rejected_and_http_errors_do_not_echo_a_key() {
    let dir = tempfile::TempDir::new_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let redirect = TcpListener::bind("127.0.0.1:0").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let redirect_addr = redirect.local_addr().unwrap();
    let base = format!("http://{}/v1", listener.local_addr().unwrap());
    let config = config(dir.path(), &base);
    let server = thread::spawn(move || {
        for (status, header, body) in [
            (
                "302 Found",
                format!("Location: http://{redirect_addr}/other\r\n"),
                r#"{"data":[]}"#,
            ),
            ("401 Unauthorized", format!("X-Upstream: {KEY}\r\n"), KEY),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            for line in BufReader::new(&stream).lines() {
                if line.unwrap().is_empty() {
                    break;
                }
            }
            write!(
                stream,
                "HTTP/1.1 {status}\r\n{header}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    let client = config.client(2);
    assert!(client
        .quotas()
        .unwrap_err()
        .to_string()
        .contains("HTTP 302"));
    let error = client.models().unwrap_err();
    assert!(matches!(error, CoreError::CredentialInvalid(_)));
    assert!(!error.to_string().contains(KEY));
    server.join().unwrap();
    redirect.set_nonblocking(true).unwrap();
    assert_eq!(
        redirect.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn gateway_redacts_only_its_own_key_and_never_sibling_keys() {
    let own_key = "secret-own-key-123";
    let sibling_key = "gateway-host";
    let own = Config {
        base: validate_base("https://gateway-host.example/secret-own-key-123/v1").unwrap(),
        name: Some("main".into()),
        key: Some(own_key.into()),
        secrets: Arc::from([own_key.to_string(), sibling_key.to_string()]),
    };
    assert_eq!(own.gateway(), "https://gateway-host.example/[hidden]/v1");
}
