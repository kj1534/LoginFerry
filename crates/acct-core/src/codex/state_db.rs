use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};

pub use acct_protocol::StateBackend;
use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};
use serde_json::{Map, Value};

use super::workspace::{State, ATOMS, OWNER_ATOMS};
use crate::{
    vault::{atomic_write, check_file, decode_json, encode_json, read_bytes},
    CoreError,
};

pub struct DesktopState {
    pub kind: StateBackend,
    pub path: PathBuf,
}

impl DesktopState {
    pub fn new(home: &Path, kind: StateBackend) -> Self {
        let name = match kind {
            StateBackend::Sqlite => ".codex-global-state.sqlite",
            StateBackend::Json => ".codex-global-state.json",
        };
        Self {
            kind,
            path: home.join(name),
        }
    }

    pub fn read(&self) -> Result<Option<Vec<u8>>, CoreError> {
        if self.kind == StateBackend::Json {
            return read_bytes(&self.path, true);
        }
        check_file(&self.path)?;
        if !self.path.try_exists()? {
            return Ok(None);
        }
        let mut conn = self.connect(OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let tx = conn.transaction().map_err(db_error)?;
        check_schema(&tx)?;
        let snapshot = read_rows(&tx)?;
        unpack(&snapshot)?;
        tx.commit().map_err(db_error)?;
        Ok(Some(snapshot))
    }

    pub(crate) fn inspect_schema(&self) -> Result<bool, CoreError> {
        self.check_paths()?;
        if !self.path.try_exists()? {
            return Ok(false);
        }
        let wal = self.sidecar("-wal");
        if wal.try_exists()? {
            // A read-only connection can still open or create SHM. Let SQLite
            // rebuild its WAL index in a private temporary directory instead.
            let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)?;
            let snapshot = Self::new(temp.path(), StateBackend::Sqlite);
            let versions = || {
                [&self.path, &wal]
                    .map(|path| {
                        let info = path.metadata()?;
                        Ok::<_, std::io::Error>((info.len(), info.modified()?))
                    })
                    .into_iter()
                    .collect::<Result<Vec<_>, _>>()
            };
            let before = versions()?;
            std::fs::copy(&self.path, &snapshot.path)?;
            std::fs::copy(&wal, snapshot.sidecar("-wal"))?;
            if versions()? != before {
                return Err(CoreError::blocked(
                    "Codex desktop database changed during the schema check",
                ));
            }
            let conn = snapshot.connect(OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            check_schema(&conn)?;
            return Ok(true);
        }
        let path = std::path::absolute(&self.path)?;
        let mut uri = url::Url::from_file_path(Path::new(&crate::journal::home_string(&path)))
            .map_err(|_| CoreError::InvalidConfig("Invalid desktop SQLite path".into()))?;
        uri.set_query(Some("immutable=1"));
        let conn = Connection::open_with_flags(
            uri.as_str(),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
        )
        .map_err(db_error)?;
        check_schema(&conn)?;
        Ok(true)
    }

    pub fn decode(&self, raw: &[u8]) -> Result<State, CoreError> {
        if self.kind == StateBackend::Json {
            return decode_json(raw, "desktop state");
        }
        let rows = unpack(raw)?;
        let mut state = Map::new();
        for ((scope, key), value) in &rows {
            if scope == "global" {
                let value: Value = decode_json(value.as_bytes(), "SQLite setting")?;
                if marker(key) && !value.as_object().is_some_and(Map::is_empty) {
                    return Err(CoreError::InvalidConfig(
                        "SQLite atom markers must be empty objects".into(),
                    ));
                }
                state.insert(key.clone(), value);
            }
        }
        for ((scope, key), value) in rows {
            let name = if scope == "atom" {
                ATOMS
            } else if scope.starts_with(OWNER_ATOMS) {
                &scope
            } else {
                continue;
            };
            let group = state
                .entry(name)
                .or_insert_with(|| Value::Object(Map::new()));
            group
                .as_object_mut()
                .expect("validated atom marker")
                .insert(key, decode_json(value.as_bytes(), "SQLite atom")?);
        }
        Ok(state)
    }

    pub fn encode(&self, state: &State, before: &[u8]) -> Result<Vec<u8>, CoreError> {
        if self.kind == StateBackend::Json {
            return encode_json(state);
        }
        let rows = unpack(before)?;
        let mut desired: Rows = rows
            .iter()
            .filter(|((scope, _), _)| {
                scope != "global" && scope != "atom" && !scope.starts_with(OWNER_ATOMS)
            })
            .map(|(pair, value)| (pair.clone(), value.clone()))
            .collect();
        for (key, value) in state {
            if marker(key) {
                let atoms = value.as_object().ok_or_else(|| {
                    CoreError::InvalidConfig("Expected SQLite atom object".into())
                })?;
                record(
                    &mut desired,
                    &rows,
                    "global",
                    key,
                    &Value::Object(Map::new()),
                )?;
                let scope = if key == ATOMS { "atom" } else { key };
                for (atom, content) in atoms {
                    record(&mut desired, &rows, scope, atom, content)?;
                }
            } else {
                record(&mut desired, &rows, "global", key, value)?;
            }
        }
        encode_json(
            &desired
                .into_iter()
                .map(|((scope, key), value)| [scope, key, value])
                .collect::<Vec<_>>(),
        )
    }

    pub fn write(&self, raw: &[u8], expected: &[u8]) -> Result<(), CoreError> {
        if self.kind == StateBackend::Json {
            if self.read()?.as_deref() != Some(expected) {
                return Err(CoreError::blocked("Desktop state changed before the write"));
            }
            return atomic_write(&self.path, raw);
        }
        let before = unpack(expected)?;
        let after = unpack(raw)?;
        let mut conn = self.connect(OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_error)?;
        check_schema(&tx)?;
        if read_rows(&tx)? != expected {
            return Err(CoreError::blocked(
                "Desktop database changed before the write",
            ));
        }
        for (scope, key) in before.keys().filter(|key| !after.contains_key(*key)) {
            tx.execute(
                "DELETE FROM settings WHERE scope=?1 AND key=?2",
                params![scope, key],
            )
            .map_err(db_error)?;
        }
        for ((scope, key), value) in &after {
            if before.get(&(scope.clone(), key.clone())) != Some(value) {
                tx.execute(
                    "INSERT INTO settings(scope,key,value) VALUES(?1,?2,?3)
                     ON CONFLICT(scope,key) DO UPDATE SET value=excluded.value",
                    params![scope, key, value],
                )
                .map_err(db_error)?;
            }
        }
        if read_rows(&tx)? != raw {
            return Err(CoreError::Internal(
                "Desktop database write verification failed".into(),
            ));
        }
        tx.commit().map_err(db_error)
    }

    fn connect(&self, flags: OpenFlags) -> Result<Connection, CoreError> {
        self.check_paths()?;
        let conn = Connection::open_with_flags(&self.path, flags).map_err(db_error)?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(db_error)?;
        Ok(conn)
    }

    fn check_paths(&self) -> Result<(), CoreError> {
        check_file(&self.path)?;
        for suffix in ["-wal", "-shm", "-journal"] {
            check_file(&self.sidecar(suffix))?;
        }
        Ok(())
    }

    fn sidecar(&self, suffix: &str) -> PathBuf {
        let mut sidecar = self.path.as_os_str().to_os_string();
        sidecar.push(suffix);
        sidecar.into()
    }
}

type Rows = BTreeMap<(String, String), String>;

fn marker(key: &str) -> bool {
    key == ATOMS || key.starts_with(OWNER_ATOMS)
}

fn db_error(error: rusqlite::Error) -> CoreError {
    if let Some(code) = error.sqlite_error_code() {
        if matches!(
            code,
            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
        ) {
            return CoreError::blocked("Codex desktop database is busy");
        }
        return CoreError::InvalidConfig(format!(
            "Cannot access the Codex desktop database ({code:?})"
        ));
    }
    CoreError::InvalidConfig("Cannot read the Codex desktop database".into())
}

fn check_schema(conn: &Connection) -> Result<(), CoreError> {
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(db_error)?;
    let mut stmt = conn
        .prepare("PRAGMA table_info(settings)")
        .map_err(db_error)?;
    let columns = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?.to_ascii_uppercase(),
                row.get::<_, i32>(3)?,
                row.get::<_, i32>(5)?,
            ))
        })
        .map_err(db_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_error)?;
    let expected = [
        ("scope", "TEXT", 1, 1),
        ("key", "TEXT", 1, 2),
        ("value", "TEXT", 1, 0),
    ];
    if version != 1
        || !columns
            .iter()
            .map(|(n, t, nullable, pk)| (n.as_str(), t.as_str(), *nullable, *pk))
            .eq(expected)
    {
        return Err(CoreError::InvalidConfig(
            "Unsupported Codex database version or settings primary key".into(),
        ));
    }
    Ok(())
}

fn read_rows(conn: &Connection) -> Result<Vec<u8>, CoreError> {
    let mut stmt = conn.prepare("SELECT scope, key, value FROM settings ORDER BY scope COLLATE BINARY, key COLLATE BINARY").map_err(db_error)?;
    let rows = stmt
        .query_map([], |row| {
            Ok([row.get::<_, String>(0)?, row.get(1)?, row.get(2)?])
        })
        .map_err(db_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_error)?;
    encode_json(&rows)
}

fn unpack(raw: &[u8]) -> Result<Rows, CoreError> {
    let mut rows = Rows::new();
    for [scope, key, value] in decode_json::<Vec<[String; 3]>>(raw, "database rows")? {
        decode_json::<Value>(value.as_bytes(), "SQLite setting")?;
        if rows.insert((scope, key), value).is_some() {
            return Err(CoreError::InvalidConfig(
                "Duplicate keys in desktop database snapshot".into(),
            ));
        }
    }
    Ok(rows)
}

fn record(
    desired: &mut Rows,
    old: &Rows,
    scope: &str,
    key: &str,
    value: &Value,
) -> Result<(), CoreError> {
    let pair = (scope.into(), key.into());
    let text = match old.get(&pair) {
        Some(raw) if decode_json::<Value>(raw.as_bytes(), "SQLite setting")? == *value => {
            raw.clone()
        }
        _ => serde_json::to_string(value)
            .map_err(|_| CoreError::Internal("Cannot encode SQLite setting".into()))?,
    };
    desired.insert(pair, text);
    Ok(())
}
