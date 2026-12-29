use std::{
    fs::{self, File, FileTimes},
    path::Path,
    sync::Arc,
    time::Duration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rusqlite::Connection;
use serde_json::{json, Value};
use tempfile::TempDir;

use super::{
    identity::parse_auth,
    service::{Service, SwitchOptions},
    state_db::StateBackend,
    workspace::{self, State, ATOMS, CONTENT_OWNER, EXPANDED_PREFIX, OWNER_ATOMS, SECTIONS},
};
use crate::{
    journal::{TargetFiles, Targets},
    vault::{encode_json, NoopTestCrypto},
    CoreError,
};

mod archive_grant;
mod desktop;
mod direct;
mod execution;
mod resume;
mod security;
mod sqlite;

fn tempdir() -> TempDir {
    // Test temp roots can be redirected by the OS through a profile symlink.
    TempDir::new_in(std::env::temp_dir().canonicalize().unwrap()).unwrap()
}

const CONFIG: &[u8] = b"# preserve CRLF\r\nmodel = \"my-own-model\"\r\n";
const LOCAL: &str = "local-demo";
const REMOTE: &str = "remote-demo";
const PRIVATE: &str = "private-cloud-cache";

pub(crate) fn auth(name: &str, generation: u8) -> Vec<u8> {
    let claims = json!({
        "email": format!("{name}@example.test"),
        "https://api.openai.com/auth": {
            "chatgpt_user_id": format!("user-{name}"), "chatgpt_account_id": name, "chatgpt_plan_type": "plus"
        }
    });
    let jwt = format!(
        "demo.{}.signature",
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    encode_json(&json!({
        "auth_mode": "chatgpt",
        "tokens": {
            "id_token": jwt, "access_token": format!("synthetic-access-{generation}"),
            "refresh_token": format!("synthetic-refresh-{name}-{generation}"), "account_id": name
        },
        "last_refresh": format!("2026-11-{generation:02}T00:00:00Z")
    }))
    .unwrap()
}

fn make_state(a: &str, b: &str) -> State {
    json!({
        CONTENT_OWNER: a,
        (format!("{OWNER_ATOMS}{a}")): {
            PRIVATE: "a-private", "sidebar-width": 296.5, (format!("{EXPANDED_PREFIX}{LOCAL}")): true,
            SECTIONS: {"alpha": {"sections": [{"id": "section", "name": "开发中"}]}}
        },
        (format!("{OWNER_ATOMS}{b}")): {PRIVATE: "b-private"},
        ATOMS: {
            "electron:onboarding-projectless-completed": true, "last_completed_onboarding": 1794157298,
            "prompt-history": ["private prompt"], "composer-prompt-drafts-v2": {"draft": "private draft"}
        },
        "local-projects": {LOCAL: {"id": LOCAL, "name": "示例项目", "rootPaths": ["D:/demo"]}},
        "remote-projects": [{"id": REMOTE, "hostId": "remote-ssh-discovered:demo-server", "remotePath": "/workspace/demo"}],
        "project-order": [LOCAL, REMOTE],
        "pinned-project-ids": [LOCAL],
        "thread-project-assignments": {
            "thread-demo": {"projectKind":"local", "projectId": LOCAL},
            "remote-thread": {"projectKind":"remote", "projectId": REMOTE}
        },
        "queued-follow-ups": [{"private": "personal-action"}],
        (workspace::storage_key("host-id-remote-control-allowed", a)): {"local": true},
        "codex-managed-remote-connections": [{"id": "remote-ssh-discovered:demo-server"}],
        "untouched-machine-setting": {"value": 9007199254740993_u64}
    }).as_object().unwrap().clone()
}

struct Fixture {
    tmp: TempDir,
    service: Service,
    a: String,
    b: String,
}

pub(crate) fn batch_desktop_fixture() -> (TempDir, Service) {
    let fixture = Fixture::new(StateBackend::Json);
    (fixture.tmp, fixture.service)
}

impl Fixture {
    fn new(kind: StateBackend) -> Self {
        let tmp = tempdir();
        let home = tmp.path().join("codex");
        fs::create_dir(&home).unwrap();
        let service = Service::with_options(
            &home,
            &tmp.path().join("data"),
            kind,
            Arc::new(NoopTestCrypto),
            || Ok(()),
        )
        .unwrap();
        let a = auth("alpha", 1);
        let b = auth("beta", 1);
        fs::write(service.home.join("auth.json"), &a).unwrap();
        fs::write(service.home.join("config.toml"), CONFIG).unwrap();
        let mut vault = service.store().load().unwrap();
        let a = vault.put_account(&a, "Alpha", false).unwrap();
        let b = vault.put_account(&b, "Beta", false).unwrap();
        service.store().save(&vault).unwrap();
        let state = make_state(&a, &b);
        if kind == StateBackend::Sqlite {
            let conn = Connection::open(&service.state.path).unwrap();
            conn.execute_batch(
                "PRAGMA user_version=1;
                CREATE TABLE settings(scope TEXT NOT NULL,key TEXT NOT NULL,value TEXT NOT NULL,PRIMARY KEY(scope,key)) WITHOUT ROWID;",
            ).unwrap();
            let before = service.state.read().unwrap().unwrap();
            let after = service.state.encode(&state, &before).unwrap();
            service.state.write(&after, &before).unwrap();
        } else {
            fs::write(&service.state.path, encode_json(&state).unwrap()).unwrap();
        }
        Self { tmp, service, a, b }
    }

    fn state(&self) -> State {
        self.service
            .state
            .decode(&self.service.state.read().unwrap().unwrap())
            .unwrap()
    }

    fn set_state(&self, state: &State) {
        let before = self.service.state.read().unwrap().unwrap();
        let new = self.service.state.encode(state, &before).unwrap();
        self.service.state.write(&new, &before).unwrap();
    }

    fn targets(&self) -> Targets {
        TargetFiles {
            auth: &self.service.home.join("auth.json"),
            state: &self.service.state,
            vault: &self.service.store().path,
        }
        .read()
        .unwrap()
    }

    fn config(&self) -> Option<(Vec<u8>, std::time::SystemTime)> {
        workspace::config_version(&self.service.home).unwrap()
    }

    fn restart(
        &self,
        kind: StateBackend,
        guard: impl Fn() -> Result<(), CoreError> + Send + Sync + 'static,
    ) -> Service {
        Service::with_options(
            &self.service.home,
            &self.service.data,
            kind,
            Arc::new(NoopTestCrypto),
            guard,
        )
        .unwrap()
    }

    fn switch(&self, target: &str) -> (usize, usize) {
        self.service
            .switch(target, SwitchOptions::default())
            .unwrap()
            .shared
    }

    fn crash_after(&self, guard_call: usize) {
        let service = self.restart(
            self.service.state.kind,
            on_guard(guard_call, || panic!("synthetic crash")),
        );
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = service.switch("Beta", SwitchOptions::default());
        }))
        .is_err());
        assert!(service.journal().pending().unwrap());
    }
}

fn on_guard(
    call: usize,
    action: impl Fn() -> Result<(), CoreError> + Send + Sync,
) -> impl Fn() -> Result<(), CoreError> + Send + Sync {
    let count = std::sync::atomic::AtomicUsize::new(0);
    move || {
        if count.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1 == call {
            action()
        } else {
            Ok(())
        }
    }
}

fn active_atoms(state: &State) -> State {
    workspace::views(state).unwrap()[state[CONTENT_OWNER].as_str().unwrap()]
        .atoms
        .clone()
}

fn catalog(state: &State) -> State {
    workspace::PROJECT_GLOBALS
        .iter()
        .filter_map(|&key| state.get(key).map(|value| (key.into(), value.clone())))
        .collect()
}

fn change_mtime(path: &Path) {
    let time = fs::metadata(path).unwrap().modified().unwrap();
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(FileTimes::new().set_modified(time + Duration::from_secs(5)))
        .unwrap();
}
