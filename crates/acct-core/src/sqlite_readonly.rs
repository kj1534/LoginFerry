//! Consistent, private read-only snapshots of SQLite databases that another
//! process may still be writing.
//!
//! Provider databases hold conversation history, so the snapshot never exposes
//! readable copies: the directory is created `0700` and every file `0600` on
//! Unix, and the live database is never opened directly because that could
//! recreate `-wal`/`-shm` sidecars behind the owner's back.

use std::{
    fs::{File, OpenOptions},
    io,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use rusqlite::{Connection, OpenFlags};

/// How often a snapshot is retried while the live database keeps changing.
const COPY_ATTEMPTS: usize = 3;
const BUSY_TIMEOUT: Duration = Duration::from_secs(2);
/// Name of the database inside the private snapshot directory.
const DB_FILE: &str = "snapshot.db";

/// Copy `path` and its sidecars into a private temporary directory and open the
/// copy read-only.
///
/// The database, `-wal`, and `-shm` files must be copied as one consistent set:
/// a checkpoint between two copies would tear the snapshot. The file states are
/// therefore compared before and after each copy and the copy is retried while
/// anything moves. A rollback `-journal` means a write transaction is in flight,
/// so no snapshot is taken while one exists. `None` means no consistent snapshot
/// could be obtained.
pub(crate) fn open_consistent_readonly_snapshot(
    path: &Path,
) -> Option<(Option<tempfile::TempDir>, Connection)> {
    for _ in 0..COPY_ATTEMPTS {
        let before = SnapshotState::read(path)?;
        if !before.db.exists {
            return None;
        }
        // A rollback journal holds pre-images of a write that may still be
        // applied, so the main database file alone is not a consistent state.
        if before.journal.exists {
            continue;
        }
        let dir = private_tempdir()?;
        if !before.copy_into(path, dir.path()) || SnapshotState::read(path)? != before {
            continue;
        }
        let db = Connection::open_with_flags(
            dir.path().join(DB_FILE),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .ok()?;
        db.busy_timeout(BUSY_TIMEOUT).ok()?;
        return Some((Some(dir), db));
    }
    None
}

/// The observable state of the database and its sidecars.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SnapshotState {
    db: FileState,
    wal: FileState,
    shm: FileState,
    /// A rollback-mode journal; its presence alone rejects a snapshot.
    journal: FileState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileState {
    exists: bool,
    len: u64,
    modified: Option<SystemTime>,
}

impl SnapshotState {
    /// Inspect the database without opening it. Symlinks and other non-regular
    /// files are rejected, and a missing database reports `exists: false`.
    fn read(path: &Path) -> Option<Self> {
        Some(Self {
            db: FileState::read(path)?,
            wal: FileState::read(&sidecar(path, "-wal"))?,
            shm: FileState::read(&sidecar(path, "-shm"))?,
            journal: FileState::read(&sidecar(path, "-journal"))?,
        })
    }

    /// Copy the database and whichever sidecars existed when it was inspected.
    fn copy_into(&self, path: &Path, dir: &Path) -> bool {
        copy_file(path, &dir.join(DB_FILE))
            && [("-wal", self.wal), ("-shm", self.shm)]
                .into_iter()
                .filter(|(_, state)| state.exists)
                .all(|(suffix, _)| {
                    copy_file(
                        &sidecar(path, suffix),
                        &dir.join(format!("{DB_FILE}{suffix}")),
                    )
                })
    }
}

impl FileState {
    fn read(path: &Path) -> Option<Self> {
        match acct_path_guard::checked_metadata(path, None).ok()? {
            Some(metadata) if metadata.is_file() => Some(Self {
                exists: true,
                len: metadata.len(),
                modified: metadata.modified().ok(),
            }),
            Some(_) => None,
            None => Some(Self {
                exists: false,
                len: 0,
                modified: None,
            }),
        }
    }
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut sidecar = path.as_os_str().to_owned();
    sidecar.push(suffix);
    PathBuf::from(sidecar)
}

fn private_tempdir() -> Option<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("account-switcher-snapshot-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.tempdir().ok()
}

/// Copy one regular file into a freshly created private file.
fn copy_file(source: &Path, target: &Path) -> bool {
    let Ok(mut input) = File::open(source) else {
        return false;
    };
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let Ok(mut output) = options.open(target) else {
        return false;
    };
    io::copy(&mut input, &mut output).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn private_database() -> (tempfile::TempDir, PathBuf, Connection) {
        let source = tempfile::tempdir().unwrap();
        let path = source.path().join("conversation_summaries.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE conversation_summaries (conversation_id TEXT, status TEXT);
             INSERT INTO conversation_summaries VALUES ('kept', 'RUNNING');",
        )
        .unwrap();
        (source, path, db)
    }

    fn names(dir: &Path) -> Vec<std::ffi::OsString> {
        let mut names: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn snapshots_an_uncheckpointed_wal_database() {
        let (source, path, _live) = private_database();
        let before = SnapshotState::read(&path).unwrap();
        let source_names = names(source.path());
        let (dir, snapshot) = open_consistent_readonly_snapshot(&path).unwrap();
        let dir = dir.unwrap();
        assert_ne!(dir.path(), source.path());
        // The snapshot keeps the row that still lives only in the live WAL.
        let rows: Vec<String> = snapshot
            .prepare("SELECT conversation_id FROM conversation_summaries")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows, ["kept"]);
        drop(snapshot);
        // Reading never touches the live database or its sidecars.
        assert_eq!(SnapshotState::read(&path).unwrap(), before);
        assert_eq!(names(source.path()), source_names);
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_directory_and_files_are_private() {
        use std::os::unix::fs::PermissionsExt;

        let (_source, path, _live) = private_database();
        let (dir, _snapshot) = open_consistent_readonly_snapshot(&path).unwrap();
        let dir = dir.unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(dir.path()), 0o700);
        let names: Vec<String> = names(dir.path())
            .into_iter()
            .map(|name| name.to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["snapshot.db", "snapshot.db-shm", "snapshot.db-wal"]);
        for name in names {
            assert_eq!(mode(&dir.path().join(&name)), 0o600, "{name:?}");
        }
    }

    #[test]
    fn a_rollback_journal_beside_the_database_has_no_snapshot() {
        let source = tempfile::tempdir().unwrap();
        let path = source.path().join("conversation_summaries.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=DELETE;
             CREATE TABLE conversation_summaries (conversation_id TEXT);
             INSERT INTO conversation_summaries VALUES ('kept');",
        )
        .unwrap();
        assert!(open_consistent_readonly_snapshot(&path).is_some());
        // An uncommitted write keeps a hot rollback journal next to the database.
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        db.execute("INSERT INTO conversation_summaries VALUES ('pending')", [])
            .unwrap();
        assert!(sidecar(&path, "-journal").exists());
        assert!(open_consistent_readonly_snapshot(&path).is_none());
        db.execute_batch("ROLLBACK").unwrap();
        assert!(!sidecar(&path, "-journal").exists());
        assert!(open_consistent_readonly_snapshot(&path).is_some());
    }

    #[test]
    fn missing_and_linked_databases_have_no_snapshot() {
        let source = tempfile::tempdir().unwrap();
        assert!(open_consistent_readonly_snapshot(&source.path().join("absent.db")).is_none());
        let target = source.path().join("target.db");
        Connection::open(&target).unwrap();
        #[cfg(unix)]
        {
            let link = source.path().join("linked.db");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(open_consistent_readonly_snapshot(&link).is_none());
        }
        // A plain directory in place of the database is not a database.
        assert!(open_consistent_readonly_snapshot(source.path()).is_none());
    }
}
