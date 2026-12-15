use rusqlite::{params, OptionalExtension};

use super::*;
use crate::codex::state_db::DesktopState;

#[test]
fn doctor_reads_committed_wal_schema_without_creating_a_shm_file() {
    let tmp = tempdir();
    let state = DesktopState::new(tmp.path(), StateBackend::Sqlite);
    assert!(!state.inspect_schema().unwrap());
    let writer = rusqlite::Connection::open(&state.path).unwrap();
    writer
        .execute_batch(
            "PRAGMA locking_mode=EXCLUSIVE;
         PRAGMA journal_mode=WAL;
         PRAGMA user_version=1;
         CREATE TABLE settings (
             scope TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (scope, key)
         );",
        )
        .unwrap();
    assert!(tmp.path().join(".codex-global-state.sqlite-wal").is_file());
    let shm = tmp.path().join(".codex-global-state.sqlite-shm");
    assert!(!shm.exists());
    assert!(state.inspect_schema().unwrap());
    assert!(!shm.exists());
    writer.execute_batch("PRAGMA journal_mode=DELETE").unwrap();
    drop(writer);
    assert!(state.inspect_schema().unwrap());
    assert!(!shm.exists());
}
fn file_identity(path: &Path) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(path).unwrap().ino()
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        };
        let file = File::open(path).unwrap();
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        assert_ne!(
            unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) },
            0
        );
        (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow)
    }
}

#[test]
fn wal_state_is_read_and_written_without_replacing_database_file() {
    let f = Fixture::new(StateBackend::Sqlite);
    let config = f.config();
    let conn = Connection::open(&f.service.state.path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; INSERT INTO settings VALUES('global','in-wal','true');",
    )
    .unwrap();
    assert!(f
        .service
        .home
        .join(".codex-global-state.sqlite-wal")
        .exists());
    assert_eq!(f.state()["in-wal"], true);
    let file = file_identity(&f.service.state.path);
    f.switch("Beta");
    assert_eq!(file_identity(&f.service.state.path), file);
    assert_eq!(f.state()["in-wal"], true);
    assert_eq!(
        conn.query_row(
            "SELECT value FROM settings WHERE scope='global' AND key=?1",
            [CONTENT_OWNER],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        json!(f.b).to_string()
    );
    assert_eq!(f.config(), config);
}

#[test]
fn unknown_scopes_raw_json_and_unrelated_tables_are_untouched() {
    let f = Fixture::new(StateBackend::Sqlite);
    let conn = Connection::open(&f.service.state.path).unwrap();
    let other = "c".repeat(64);
    let rows = [
        (
            "future-scope".into(),
            "future".into(),
            r#" { "big": 9007199254740993 } "#,
        ),
        (
            "global".into(),
            "future-global".into(),
            r#"{"z": 1, "a": true}"#,
        ),
        (
            "global".into(),
            format!("electron-owner-value:future-private:{}", f.a),
            r#"{ "private": true }"#,
        ),
        (
            format!("{OWNER_ATOMS}{other}"),
            "future-private".into(),
            "[ 1, 2 ]",
        ),
        ("global".into(), format!("{OWNER_ATOMS}{other}"), "{ }"),
    ];
    for (scope, key, value) in &rows {
        conn.execute(
            "INSERT INTO settings VALUES(?1,?2,?3)",
            params![scope, key, value],
        )
        .unwrap();
    }
    conn.execute_batch(
        "CREATE TABLE untouched(value TEXT);
         INSERT INTO untouched VALUES('unrelated table');
         CREATE TRIGGER protect_global BEFORE UPDATE ON settings
             WHEN OLD.key='future-global' BEGIN SELECT RAISE(ABORT,'unexpected rewrite'); END;",
    )
    .unwrap();
    f.switch("Beta");
    assert!(!f
        .state()
        .contains_key(&format!("electron-owner-value:future-private:{}", f.b)));
    for (scope, key, value) in rows {
        let raw: String = conn
            .query_row(
                "SELECT value FROM settings WHERE scope=?1 AND key=?2",
                params![scope, key],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(raw, value);
    }
    let untouched: String = conn
        .query_row("SELECT value FROM untouched", [], |row| row.get(0))
        .unwrap();
    assert_eq!(untouched, "unrelated table");
}

#[test]
fn sqlite_atom_markers_and_removed_rows_match_desktop_schema() {
    let f = Fixture::new(StateBackend::Sqlite);
    f.switch("Beta");
    let conn = Connection::open(&f.service.state.path).unwrap();
    let query = |scope: &str, name: &str| {
        conn.query_row(
            "SELECT value FROM settings WHERE scope=?1 AND key=?2",
            [scope, name],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .unwrap()
    };
    for name in [
        ATOMS.into(),
        format!("{OWNER_ATOMS}{}", f.a),
        format!("{OWNER_ATOMS}{}", f.b),
    ] {
        assert_eq!(query("global", &name).unwrap(), "{}");
    }
    assert_eq!(query("atom", "prompt-history"), None);
    assert!(query(&format!("{OWNER_ATOMS}{}", f.b), "sidebar-width").is_some());
}

#[test]
fn schema_version_and_wrong_pk_are_refused_without_json_fallback() {
    let f = Fixture::new(StateBackend::Sqlite);
    let before = f.targets();
    fs::write(
        f.service.home.join(".codex-global-state.json"),
        encode_json(&f.state()).unwrap(),
    )
    .unwrap();
    let conn = Connection::open(&f.service.state.path).unwrap();
    conn.execute_batch("PRAGMA user_version=2;").unwrap();
    assert!(f.service.switch("Beta", SwitchOptions::default()).is_err());
    assert_eq!(fs::read(f.service.home.join("auth.json")).ok(), before.auth);
    assert!(!f.service.journal().pending().unwrap());
    let selected = f
        .service
        .switch(
            "Beta",
            SwitchOptions {
                state_backend: Some(StateBackend::Json),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(selected.data.state_backend, Some(StateBackend::Json));
    let json_state = DesktopState::new(&f.service.home, StateBackend::Json);
    assert_eq!(
        json_state
            .decode(&json_state.read().unwrap().unwrap())
            .unwrap()[CONTENT_OWNER],
        f.b
    );
    let sqlite_version: u32 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(sqlite_version, 2);
    let path = f.tmp.path().join("wrong");
    fs::create_dir(&path).unwrap();
    let db = DesktopState::new(&path, StateBackend::Sqlite);
    assert!(db.read().unwrap().is_none());
    let conn = Connection::open(&db.path).unwrap();
    conn.execute_batch(
        "PRAGMA user_version=1;
         CREATE TABLE settings(scope text NOT NULL,key TEXT NOT NULL,value TEXT NOT NULL,PRIMARY KEY(key,scope));",
    ).unwrap();
    assert!(db.read().is_err());
}

#[test]
fn compare_exchange_checks_rows_after_acquiring_the_immediate_transaction() {
    let f = Fixture::new(StateBackend::Sqlite);
    let before = f.service.state.read().unwrap().unwrap();
    let mut state = f.state();
    state.insert("future".into(), json!(true));
    let after = f.service.state.encode(&state, &before).unwrap();
    let conn = Connection::open(&f.service.state.path).unwrap();
    conn.execute_batch(
        "BEGIN IMMEDIATE; INSERT INTO settings VALUES('global','external-update','true');",
    )
    .unwrap();
    let backend = &f.service.state;
    std::thread::scope(|scope| {
        let (started, wait) = std::sync::mpsc::channel();
        let write = scope.spawn(move || {
            started.send(()).unwrap();
            backend.write(&after, &before)
        });
        wait.recv().unwrap();
        assert!(!write.is_finished());
        conn.execute_batch("COMMIT").unwrap();
        assert_eq!(
            write.join().unwrap().unwrap_err().code(),
            "PREFLIGHT_BLOCKED"
        );
    });
    assert_eq!(f.state()["external-update"], true);
    assert!(!f.state().contains_key("future"));
}

#[test]
fn sqlite_error_or_post_write_trigger_drift_rolls_back_all_targets() {
    for trigger in [
        "CREATE TRIGGER fail_insert BEFORE INSERT ON settings WHEN NEW.scope LIKE 'electron-owner-atoms:%' BEGIN SELECT RAISE(ABORT,'injected'); END",
        "CREATE TRIGGER changed AFTER UPDATE ON settings WHEN NEW.key='electron-renderer-content-owner' BEGIN INSERT INTO settings VALUES('global','changed','true'); END",
    ] {
        let f = Fixture::new(StateBackend::Sqlite);
        let conn = Connection::open(&f.service.state.path).unwrap();
        conn.execute_batch(trigger).unwrap();
        let before = f.targets();
        assert!(f.service.switch("Beta", SwitchOptions::default()).is_err());
        assert!(f.targets() == before);
        assert!(!f.service.journal().pending().unwrap());
    }
}

#[test]
fn synthetic_sqlite_replica_matches_catalog_across_multiple_switches() {
    let f = Fixture::new(StateBackend::Sqlite);
    let copy = f.tmp.path().join("replica.sqlite");
    // VACUUM INTO creates a consistent replica from the synthetic database.
    let conn = Connection::open(&f.service.state.path).unwrap();
    conn.execute("VACUUM INTO ?1", [copy.to_str().unwrap()])
        .unwrap();
    drop(conn);
    fs::copy(copy, &f.service.state.path).unwrap();
    let conn = Connection::open(&f.service.state.path).unwrap();
    assert_eq!(
        conn.query_row("PRAGMA quick_check", [], |row| row.get::<_, String>(0))
            .unwrap(),
        "ok"
    );
    let expected = catalog(&f.state());
    let counts = f.service.inspect().unwrap().shared;
    for owner in [&f.b, &f.a, &f.b] {
        assert_eq!(f.switch(owner), counts);
        assert_eq!(f.state()[CONTENT_OWNER], *owner);
        assert_eq!(catalog(&f.state()), expected);
    }
}
