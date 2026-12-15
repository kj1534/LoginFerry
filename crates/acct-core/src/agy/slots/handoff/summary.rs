//! Transfer rows keyed by conversation_id only. Never install source schema SQL,
//! another conversation's summary, shared settings or global search metadata.
use rusqlite::{params_from_iter, types::Value, Connection};
use sha2::{Digest, Sha256};

use super::{conflict, sql_error, CoreError};

const TABLES: [&str; 3] = [
    "conversation_summaries",
    "conversation_parents",
    "conversations_fts",
];

// AGY 1.5.x bootstraps its search index on first use. If an index is already
// present, copy the matching FTS chunks. Otherwise let AGY build it itself.
pub(super) const CREATE: &str = r#"
CREATE TABLE IF NOT EXISTS conversation_summaries (
    conversation_id TEXT PRIMARY KEY, title TEXT NOT NULL DEFAULT '',
    preview TEXT NOT NULL DEFAULT '', step_count INTEGER NOT NULL DEFAULT 0,
    last_modified_time DATETIME NOT NULL, workspace_uris TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '',
    project_id TEXT NOT NULL DEFAULT '', agent_name TEXT NOT NULL DEFAULT '',
    parent_conversation_id TEXT NOT NULL DEFAULT '', nesting_depth INTEGER NOT NULL DEFAULT 0,
    battle_id TEXT NOT NULL DEFAULT '', winning_conversation_id TEXT NOT NULL DEFAULT '',
    not_fully_idle NUMERIC NOT NULL DEFAULT false, killed NUMERIC NOT NULL DEFAULT false,
    last_user_input_time DATETIME NOT NULL, last_user_input_step_index INTEGER NOT NULL DEFAULT -1,
    app_data_dir TEXT NOT NULL DEFAULT '', raw_summary BLOB, group_id TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS conversation_parents (
    conversation_id TEXT PRIMARY KEY, parent_id TEXT NOT NULL
) WITHOUT ROWID;"#;

fn present(db: &Connection, table: &str) -> Result<bool, CoreError> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1)",
        [table],
        |row| row.get(0),
    )
    .map_err(sql_error)
}

fn writable(db: &Connection) -> Result<(), CoreError> {
    let triggers: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='trigger')",
            [],
            |row| row.get(0),
        )
        .map_err(sql_error)?;
    if triggers {
        return Err(CoreError::blocked(
            "Unexpected trigger in AGY summary database",
        ));
    }
    Ok(())
}

pub(super) fn insert(source: &Connection, dest: &Connection, id: &str) -> Result<(), CoreError> {
    writable(dest)?;
    dest.execute_batch(CREATE).map_err(sql_error)?;
    for table in TABLES {
        if !present(dest, table)? {
            continue;
        }
        let occupied: bool = dest
            .query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE conversation_id=?1)"),
                [id],
                |row| row.get(0),
            )
            .map_err(sql_error)?;
        if occupied {
            return Err(conflict());
        }
        if table != TABLES[0] && !present(source, table)? {
            continue;
        }
        let mut read = source
            .prepare(&format!("SELECT * FROM {table} WHERE conversation_id=?1"))
            .map_err(sql_error)?;
        let names = read
            .column_names()
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        if names
            .iter()
            .any(|n| !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        {
            return Err(CoreError::blocked("Invalid AGY summary column name"));
        }
        let placeholders = vec!["?"; names.len()].join(",");
        let mut write = dest
            .prepare(&format!(
                "INSERT INTO {table} ({}) VALUES ({placeholders})",
                names.join(",")
            ))
            .map_err(sql_error)?;
        let mut rows = read.query([id]).map_err(sql_error)?;
        let mut count = 0;
        while let Some(row) = rows.next().map_err(sql_error)? {
            let mut values = Vec::with_capacity(names.len());
            for (index, name) in names.iter().enumerate() {
                values.push(match name.as_str() {
                    // AGY 1.5.31 stores a logical data directory, not the slot path.
                    "app_data_dir" => Value::Text("antigravity-cli".to_owned()),
                    "not_fully_idle" => Value::Integer(0),
                    _ => row.get::<_, Value>(index).map_err(sql_error)?,
                });
            }
            write.execute(params_from_iter(values)).map_err(sql_error)?;
            count += 1;
        }
        if table == TABLES[0] && count != 1 {
            return Err(CoreError::blocked(
                "Missing or ambiguous AGY conversation summary",
            ));
        }
    }
    Ok(())
}

pub(super) fn hash_rows(db: &Connection, id: &str, hash: &mut Sha256) -> Result<(), CoreError> {
    use rusqlite::types::ValueRef;
    for table in TABLES {
        if !present(db, table)? {
            continue;
        }
        let order = if table == TABLES[2] {
            "chunk_index"
        } else {
            "conversation_id"
        };
        let mut statement = db
            .prepare(&format!(
                "SELECT * FROM {table} WHERE conversation_id=?1 ORDER BY {order}"
            ))
            .map_err(sql_error)?;
        let columns = statement.column_count();
        let mut rows = statement.query([id]).map_err(sql_error)?;
        while let Some(row) = rows.next().map_err(sql_error)? {
            hash.update(table.as_bytes());
            for column in 0..columns {
                match row.get_ref(column).map_err(sql_error)? {
                    ValueRef::Null => hash.update([0]),
                    ValueRef::Integer(i) => {
                        hash.update([1]);
                        hash.update(i.to_le_bytes());
                    }
                    ValueRef::Real(f) => {
                        hash.update([2]);
                        hash.update(f.to_le_bytes());
                    }
                    value @ (ValueRef::Text(bytes) | ValueRef::Blob(bytes)) => {
                        hash.update([if matches!(value, ValueRef::Text(_)) {
                            3
                        } else {
                            4
                        }]);
                        hash.update((bytes.len() as u64).to_le_bytes());
                        hash.update(bytes);
                    }
                }
            }
        }
    }
    Ok(())
}

pub(super) fn remove(db: &Connection, id: &str) -> Result<(), CoreError> {
    writable(db)?;
    for table in TABLES {
        if present(db, table)? {
            db.execute(
                &format!("DELETE FROM {table} WHERE conversation_id=?1"),
                [id],
            )
            .map_err(sql_error)?;
        }
    }
    Ok(())
}
