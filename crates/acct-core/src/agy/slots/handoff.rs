//! Copy one stopped AGY conversation without copying a home or swapping credentials.
//! The source stays intact. Undo is refused as soon as the destination changes.
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    time::Duration,
};

use rusqlite::{Connection, DatabaseName, TransactionBehavior};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{
    lock_run_home, managed_home_name, prepare_homes_root, require_run_finished, resolve_run_home,
    AgyStore, CoreError, OperationLock, Paths, HANDOFF_PENDING,
};
use crate::{
    journal::home_string,
    sqlite_readonly::open_consistent_readonly_snapshot,
    vault::{atomic_write, check_file, create_private_dir, read_bytes, reject_reparse_or_symlink},
};

mod summary;

const SUMMARY: &str = "conversation_summaries.db";

fn sql_error(_: rusqlite::Error) -> CoreError {
    CoreError::blocked("AGY conversation database is busy, damaged or incompatible")
}

fn conflict() -> CoreError {
    CoreError::blocked(
        "Destination conversation already exists or has changed. Refusing to overwrite it",
    )
}

fn validate_id(id: &str) -> Result<(), CoreError> {
    if id.len() == 36
        && id.bytes().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
    {
        Ok(())
    } else {
        Err(CoreError::InvalidArgs(
            "Expected an AGY conversation UUID".into(),
        ))
    }
}

fn presence(app: &Path, id: &str) -> Result<OperationLock, CoreError> {
    OperationLock::at(&app.join("presence"), &format!("{id}.lock"))
        .map_err(|_| CoreError::blocked("AGY conversation presence lock is busy or unsafe"))
}

fn checked_database(path: &Path, require_empty: bool) -> Result<(), CoreError> {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        let file = Path::new(&name);
        check_file(file)?;
        if file.try_exists()? {
            if require_empty {
                return Err(conflict());
            }
            private_file(file)?;
        }
    }
    Ok(())
}

fn snapshot(path: &Path) -> Result<(Option<tempfile::TempDir>, Connection), CoreError> {
    checked_database(path, false)?;
    open_consistent_readonly_snapshot(path)
        .ok_or_else(|| CoreError::blocked("A consistent AGY database snapshot is unavailable"))
}

fn private_file(path: &Path) -> Result<fs::File, CoreError> {
    check_file(path)?;
    let file = fs::File::open(path)?;
    #[cfg(unix)]
    let links = {
        use std::os::unix::fs::MetadataExt;
        file.metadata()?.nlink()
    };
    #[cfg(windows)]
    let links = {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the file remains open and info has the size required by the API.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        info.nNumberOfLinks
    };
    if links != 1 {
        return Err(CoreError::blocked("AGY handoff refuses hard links"));
    }
    Ok(file)
}

fn validate_history(db: &Connection, id: &str) -> Result<(), CoreError> {
    let valid: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM trajectory_meta WHERE cascade_id=?1)
          AND NOT EXISTS(SELECT 1 FROM trajectory_meta WHERE cascade_id IS NOT ?1)",
            [id],
            |row| row.get(0),
        )
        .map_err(sql_error)?;
    if !valid {
        return Err(CoreError::blocked(
            "The AGY conversation ID does not match its database",
        ));
    }
    Ok(())
}

fn validate_route(app: &Path, id: &str) -> Result<(), CoreError> {
    let (_db_dir, db) = snapshot(&app.join("conversations").join(format!("{id}.db")))?;
    validate_history(&db, id)?;
    let (_index_dir, index) = snapshot(&app.join(SUMMARY))?;
    let unique: bool = index
        .query_row(
            "SELECT count(*)=1 FROM conversation_summaries WHERE conversation_id=?1",
            [id],
            |row| row.get(0),
        )
        .map_err(sql_error)?;
    if !unique {
        return Err(conflict());
    }
    Ok(())
}

fn stage_history(source: &Path, stage: &Path, id: &str) -> Result<(), CoreError> {
    let (_dir, db) = snapshot(&source.join("conversations").join(format!("{id}.db")))?;
    validate_history(&db, id)?;
    let history = stage.join("history.db");
    // SQLite backup includes committed WAL pages. Copying the bare .db would lose turns.
    db.backup(DatabaseName::Main, &history, None)
        .map_err(sql_error)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&history, fs::Permissions::from_mode(0o600))?;
    }
    let brain = source.join("brain").join(id);
    reject_reparse_or_symlink(&brain)?;
    if brain.try_exists()? {
        copy_brain(&brain, &stage.join("brain"))?;
    }
    Ok(())
}

fn copy_brain(source: &Path, destination: &Path) -> Result<(), CoreError> {
    create_private_dir(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let path = entry.path();
        reject_reparse_or_symlink(&path)?;
        let name = entry.file_name();
        let lower = name.to_string_lossy().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "auth.json"
                | "credentials.json"
                | "antigravity-oauth-token"
                | "jetski-standalone-oauth-token"
                | "antigravity-oauth-token-unified"
                | "jetski-standalone-oauth-token-unified"
                | "antigravity-unified-session"
                | "credential-user-scope"
                | ".env"
                | ".ssh"
                | ".git"
        ) {
            return Err(CoreError::blocked(
                "A credential or repository file was found in AGY brain data",
            ));
        }
        let output = destination.join(name);
        if path.is_dir() {
            copy_brain(&path, &output)?;
        } else {
            let mut input = private_file(&path)?;
            let mut options = fs::OpenOptions::new();
            options.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(output)?;
            io::copy(&mut input, &mut file)?;
            file.sync_all()?;
        }
    }
    Ok(())
}

fn hash_tree(path: &Path, hash: &mut Sha256) -> Result<(), CoreError> {
    reject_reparse_or_symlink(path)?;
    if path.is_dir() {
        let mut children = fs::read_dir(path)?.collect::<Result<Vec<_>, _>>()?;
        children.sort_by_key(|entry| entry.file_name());
        hash.update(b"dir");
        hash.update((children.len() as u64).to_le_bytes());
        for entry in children {
            let name = entry.file_name();
            hash.update((name.len() as u64).to_le_bytes());
            hash.update(name.as_encoded_bytes());
            hash_tree(&entry.path(), hash)?;
        }
    } else {
        let mut file = private_file(path)?;
        hash.update(b"file");
        hash.update(file.metadata()?.len().to_le_bytes());
        let mut buf = [0; 16384];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
        }
    }
    Ok(())
}

fn fingerprint(
    history: &Path,
    brain: &Path,
    index: &Connection,
    source: &str,
    id: &str,
) -> Result<String, CoreError> {
    let mut hash = Sha256::new();
    hash.update(source.as_bytes());
    hash.update(id.as_bytes());
    hash_tree(history, &mut hash)?;
    reject_reparse_or_symlink(brain)?;
    if brain.try_exists()? {
        hash_tree(brain, &mut hash)?;
    }
    summary::hash_rows(index, id, &mut hash)?;
    Ok(format!("{:x}", hash.finalize()))
}

fn publish(tx: rusqlite::Transaction<'_>, files: Vec<(PathBuf, PathBuf)>) -> Result<(), CoreError> {
    let mut moved = Vec::new();
    let result = (|| {
        for (from, to) in &files {
            if to.try_exists()? {
                return Err(conflict());
            }
            fs::rename(from, to)?;
            moved.push((from, to));
        }
        tx.commit().map_err(sql_error)
    })();
    if result.is_err() {
        for (from, to) in moved.into_iter().rev() {
            if fs::rename(to, from).is_err() {
                return Err(CoreError::RecoveryRequired(
                    "Undo the incomplete AGY file transfer before resuming".into(),
                ));
            }
        }
    }
    result
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Copy,
    Undo,
    Resolve,
}

fn receipt_value(path: &Path, source: &str, target: &str, id: &str) -> Result<String, CoreError> {
    let bytes = read_bytes(path, false)?.ok_or_else(conflict)?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| conflict())?;
    if value["source"] != managed_home_name(source)
        || value["destination"] != managed_home_name(target)
        || value["conversation_id"] != id
    {
        return Err(conflict());
    }
    value["digest"]
        .as_str()
        .filter(|digest| digest.len() == 64 && digest.bytes().all(|c| c.is_ascii_hexdigit()))
        .map(str::to_owned)
        .ok_or_else(conflict)
}

/// The alias selects a credential slot, never the desktop or a global login.
pub fn transfer(
    paths: &Paths,
    from: &str,
    to: &str,
    conversation: &str,
    action: Action,
    require_consumer: bool,
) -> Result<Value, CoreError> {
    let undo = action == Action::Undo;
    validate_id(conversation)?;
    let id = conversation.to_ascii_lowercase();
    let store = AgyStore::new(paths);
    let _operation = store.lock_clear()?;
    let vault = store.load()?;
    let (_, source) = vault.resolve_switch_target(from)?;
    let (_, dest) = vault.resolve_switch_target(to)?;
    if require_consumer
        && (!source.token_payload.is_business()
            || !matches!(
                dest.token_payload.auth_method,
                Some(super::AuthMethod::Consumer)
            ))
    {
        return Err(CoreError::blocked(
            "Automatic AGY handoff requires a project source and an explicit consumer destination",
        ));
    }
    let (src, dst) = (&source.credential_id, &dest.credential_id);
    if src == dst {
        return Err(CoreError::InvalidArgs(
            "AGY handoff requires different slots".into(),
        ));
    }
    let (_, root) = prepare_homes_root(paths)?;
    let mut ids = [src, dst];
    ids.sort();
    let _a = lock_run_home(&root, ids[0])?;
    let _b = lock_run_home(&root, ids[1])?;
    let home = |key: &str| -> Result<PathBuf, CoreError> {
        let dir = resolve_run_home(&root, &managed_home_name(key))?;
        require_run_finished(&dir)?;
        Ok(dir.join("antigravity-cli"))
    };
    let source = home(src)?;
    let destination = home(dst)?;
    let db_name = format!("{id}.db");
    let original = source.join("conversations").join(&db_name);
    check_file(&original)?;
    if !original.try_exists()? {
        return Err(CoreError::blocked("Original AGY conversation is missing"));
    }
    let _origin = presence(&source, &id)?;
    let _target = presence(&destination, &id)?;
    let history = destination.join("conversations").join(db_name);
    let brain = destination.join("brain").join(&id);
    let receipt = destination.join(format!(".acct-handoff-{id}"));
    let index = destination.join(SUMMARY);
    reject_reparse_or_symlink(&brain)?;
    check_file(&receipt)?;
    checked_database(&index, false)?;
    if action == Action::Resolve {
        let migrated = receipt.try_exists()?;
        checked_database(&history, !migrated)?;
        if migrated {
            receipt_value(&receipt, src, dst, &id)?;
            if !history.try_exists()? || !index.try_exists()? {
                return Err(conflict());
            }
            validate_route(&destination, &id)?;
        } else {
            if brain.try_exists()? {
                return Err(conflict());
            }
            validate_route(&source, &id)?;
        }
        return Ok(json!({
            "action":"resolve", "conversation_id": id, "migrated": migrated,
            "slot": if migrated { dst } else { src },
        }));
    }
    checked_database(&history, !undo)?;
    if !undo && (brain.try_exists()? || receipt.try_exists()?) {
        return Err(conflict());
    }
    if undo && (!index.try_exists()? || !receipt.try_exists()? || !history.try_exists()?) {
        return Err(conflict());
    }
    let stage = tempfile::Builder::new()
        .prefix(".acct-stage-")
        .tempdir_in(&destination)?;
    let staged = stage.path();
    let staged_db = staged.join("history.db");
    let staged_brain = staged.join("brain");
    let staged_receipt = staged.join("receipt");
    if !undo {
        stage_history(&source, staged, &id)?;
        create_private_dir(&destination.join("conversations"))?;
        create_private_dir(&destination.join("brain"))?;
    }
    let mut db = Connection::open(&index).map_err(sql_error)?;
    db.busy_timeout(Duration::from_secs(1)).map_err(sql_error)?;
    db.execute_batch("PRAGMA trusted_schema=OFF;")
        .map_err(sql_error)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sql_error)?;
    let mut moves = Vec::new();
    if undo {
        let expected = receipt_value(&receipt, src, dst, &id)?;
        for suffix in ["-wal", "-shm", "-journal"] {
            if history
                .with_file_name(format!("{id}.db{suffix}"))
                .try_exists()?
            {
                return Err(conflict());
            }
        }
        if expected != fingerprint(&history, &brain, &tx, src, &id)? {
            return Err(conflict());
        }
        summary::remove(&tx, &id)?;
        moves.push((history, staged_db));
        if brain.try_exists()? {
            moves.push((brain, staged_brain));
        }
        moves.push((receipt, staged_receipt));
    } else {
        let (_snapshot, from_db) = snapshot(&source.join(SUMMARY))?;
        summary::insert(&from_db, &tx, &id)?;
        let mark = fingerprint(&staged_db, &staged_brain, &tx, src, &id)?;
        let receipt_data = json!({
            "source":managed_home_name(src),"destination":managed_home_name(dst),
            "conversation_id": id, "digest": mark,
        });
        atomic_write(&staged_receipt, receipt_data.to_string().as_bytes())?;
        moves.push((staged_db, history));
        if staged_brain.try_exists()? {
            moves.push((staged_brain, brain));
        }
        moves.push((staged_receipt, receipt));
    }
    // The summary transaction and renames are separate resources. A crash
    // leaves a durable pointer, even when the SQL commit outcome is unknown.
    let marker = destination
        .parent()
        .expect("slot home")
        .join(HANDOFF_PENDING);
    let action = if undo { "undo" } else { "copy" };
    let pending = json!({
        "conversation_id": id, "action": action,
        "stage": staged.file_name().expect("staging directory").to_string_lossy(),
        "source": managed_home_name(src),
    });
    atomic_write(&marker, pending.to_string().as_bytes())?;
    let result = publish(tx, moves);
    if matches!(result, Err(CoreError::RecoveryRequired(_))) || super::remove_file(&marker).is_err()
    {
        let retained = stage.keep();
        return Err(CoreError::RecoveryRequired(format!(
            "Reconcile AGY {action} of {id} before resuming. Inspect {}",
            retained.display()
        )));
    }
    result?;
    Ok(json!({
        "action": action, "conversation_id": id, "from":from, "to":to, "slot":dst,
        "resume_argv": (!undo).then(|| json!(["acct","--data-dir",home_string(&paths.data_dir),"run","agy",dst,"--","agy","--conversation",id]))
    }))
}

#[cfg(test)]
mod tests;
