use super::*;
use crate::agy::slots::{
    import, parse_cli_token, read_isolated_token, write_isolated_token, RunTarget, RUN_PENDING,
};

const ID: &str = "2ce52bb0-3f25-41fc-999e-37860ad61ff4";
const OTHER: &str = "9a6462d1-808b-4052-8371-ac503fb75260";
const EMAIL: &str = "billing@example.test";

fn seed_index(dir: &Path, id: &str) -> Connection {
    let db = Connection::open(dir.join(SUMMARY)).unwrap();
    db.execute_batch("PRAGMA journal_mode=WAL;PRAGMA wal_autocheckpoint=0;")
        .unwrap();
    db.execute_batch(summary::CREATE).unwrap();
    db.execute_batch("CREATE VIRTUAL TABLE conversations_fts USING fts5(conversation_id UNINDEXED,chunk_index UNINDEXED,title)").unwrap();
    db.execute(
        "INSERT INTO conversation_summaries (conversation_id, title, workspace_uris, last_modified_time,last_user_input_time,app_data_dir)
         VALUES(?1,'prior context','[\"file:///project\"]',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,'antigravity-cli')",
        [id]
    ).unwrap();
    db.execute("INSERT INTO conversation_parents VALUES(?1,'parent')", [id])
        .unwrap();
    db.execute(
        "INSERT INTO conversations_fts VALUES(?1,0,'prior context')",
        [id],
    )
    .unwrap();
    db
}

struct Fixture {
    _tmp: tempfile::TempDir,
    paths: Paths,
    src: PathBuf,
    dest: PathBuf,
    _db: Connection,
    index: Connection,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let paths = Paths::from_dirs(
            temp.path().join("home"),
            temp.path().join("acct"),
            None,
            None,
        );
        let make = |method: &str, alias: &str, email: &str| {
            let file = temp.path().join(format!("{alias}.json"));
            let json = json!({
                "auth_method":method,"id_token_email":email, "project_id": if method=="gcp" { Some("fixture-project") } else { None },
                "token":{"refresh_token": alias}
            }).to_string();
            fs::write(&file, &json).unwrap();
            import(&paths, &file, Some(alias)).unwrap();
            let store = AgyStore::new(&paths);
            let plan = super::super::prepare_run(&paths, &store, RunTarget::Alias(alias)).unwrap();
            let token = parse_cli_token(json.as_bytes()).unwrap();
            write_isolated_token(&plan.dir, &token).unwrap();
            plan.dir.join("antigravity-cli")
        };
        let src = make("gcp", "project", EMAIL);
        let dest = make("consumer", "pro", "subscriber@example.test");
        create_private_dir(&src.join("conversations")).unwrap();
        let db = Connection::open(src.join(format!("conversations/{ID}.db"))).unwrap();
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE trajectory_meta (cascade_id TEXT); CREATE TABLE steps (content TEXT)").unwrap();
        db.execute("INSERT INTO trajectory_meta VALUES(?1)", [ID])
            .unwrap();
        db.execute("INSERT INTO steps VALUES ('committed in WAL')", [])
            .unwrap();
        let source_index = seed_index(&src, ID);
        source_index
            .execute(
                "INSERT INTO conversation_parents VALUES('unrelated','private')",
                [],
            )
            .unwrap();
        atomic_write(&src.join(format!("brain/{ID}/notes.md")), b"task history").unwrap();
        atomic_write(&src.join(format!("brain/{OTHER}/private.md")), b"unrelated").unwrap();
        atomic_write(&src.join("cache/example"), b"do not copy").unwrap();
        seed_index(&dest, OTHER);
        Self {
            _tmp: temp,
            paths,
            src,
            dest,
            _db: db,
            index: source_index,
        }
    }

    fn copy(&self, undo: bool) -> Result<Value, CoreError> {
        transfer(
            &self.paths,
            "project",
            "pro",
            ID,
            if undo { Action::Undo } else { Action::Copy },
            true,
        )
    }

    fn count(&self, table: &str, id: &str) -> u32 {
        Connection::open(self.dest.join(SUMMARY))
            .unwrap()
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE conversation_id=?1"),
                [id],
                |r| r.get(0),
            )
            .unwrap()
    }
}

#[test]
fn one_wal_conversation_can_be_copied_and_undone_without_touching_other_rows_or_tokens() {
    let f = Fixture::new();
    let read = |dir: &Path| read_isolated_token(dir.parent().unwrap()).unwrap();
    let before = (read(&f.src), read(&f.dest));
    let result = f.copy(false).unwrap();
    assert_eq!(result["conversation_id"], ID);
    assert_eq!(result["resume_argv"][8], "--conversation");
    assert_eq!(result["resume_argv"][9], ID);
    let history = f.dest.join(format!("conversations/{ID}.db"));
    let text: String = Connection::open(&history)
        .unwrap()
        .query_row("SELECT content FROM steps", [], |r| r.get(0))
        .unwrap();
    assert_eq!(text, "committed in WAL");
    let app: String = Connection::open(f.dest.join(SUMMARY))
        .unwrap()
        .query_row(
            "SELECT app_data_dir FROM conversation_summaries WHERE conversation_id=?1",
            [ID],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(app, "antigravity-cli");
    assert_eq!(
        fs::read(f.dest.join(format!("brain/{ID}/notes.md"))).unwrap(),
        b"task history"
    );
    assert!(!f.dest.join(format!("brain/{OTHER}")).exists());
    assert!(!f.dest.join("cache").exists());
    for table in [
        "conversation_summaries",
        "conversation_parents",
        "conversations_fts",
    ] {
        assert_eq!(f.count(table, ID), 1);
        assert_eq!(f.count(table, OTHER), 1);
        assert_eq!(f.count(table, "unrelated"), 0);
    }
    assert_eq!(f.copy(false).unwrap_err().exit_code() as i32, 3);
    f.copy(true).unwrap();
    assert!(!history.exists());
    assert!(!f.dest.join(format!("brain/{ID}")).exists());
    for table in [
        "conversation_summaries",
        "conversation_parents",
        "conversations_fts",
    ] {
        assert_eq!(f.count(table, ID), 0);
        assert_eq!(f.count(table, OTHER), 1);
    }
    assert_eq!((read(&f.src), read(&f.dest)), before);
    assert!(f.src.join(format!("conversations/{ID}.db")).is_file());
}

#[test]
fn refuses_active_slots_presence_unfinished_writeback_and_changed_destinations() {
    let f = Fixture::new();
    let store = AgyStore::new(&f.paths);
    for (alias, dir) in [("project", &f.src), ("pro", &f.dest)] {
        let plan = super::super::prepare_run(&f.paths, &store, RunTarget::Alias(alias)).unwrap();
        assert_eq!(f.copy(false).unwrap_err().exit_code() as i32, 3);
        drop(plan);
        let lock = presence(dir, ID).unwrap();
        assert_eq!(f.copy(false).unwrap_err().exit_code() as i32, 3);
        drop(lock);
        let marker = dir.parent().unwrap().join(RUN_PENDING);
        atomic_write(&marker, b"incomplete").unwrap();
        assert_eq!(f.copy(false).unwrap_err().exit_code() as i32, 3);
        fs::remove_file(marker).unwrap();
    }
    assert_eq!(
        transfer(&f.paths, "project", "pro", "../other", Action::Copy, false)
            .unwrap_err()
            .exit_code() as i32,
        2
    );
    f.copy(false).unwrap();
    let history = f.dest.join(format!("conversations/{ID}.db"));
    Connection::open(&history)
        .unwrap()
        .execute("INSERT INTO steps VALUES('resumed')", [])
        .unwrap();
    assert_eq!(f.copy(true).unwrap_err().exit_code() as i32, 3);
    assert_eq!(f.count("conversation_summaries", ID), 1);
    assert!(history.exists());
}

#[test]
fn missing_summary_or_linked_artifact_never_publishes_a_partial_history() {
    let f = Fixture::new();
    let artifact = f.src.join(format!("brain/{ID}/outside"));
    fs::hard_link(
        f.src.parent().unwrap().join(super::super::TOKEN_PATH),
        &artifact,
    )
    .unwrap();
    assert_eq!(f.copy(false).unwrap_err().exit_code() as i32, 3);
    fs::remove_file(artifact).unwrap();
    f.index
        .execute(
            "DELETE FROM conversation_summaries WHERE conversation_id=?1",
            [ID],
        )
        .unwrap();
    assert!(f.copy(false).is_err());
    assert_eq!(f.count("conversation_summaries", OTHER), 1);
    assert_eq!(f.count("conversation_parents", ID), 0);
    assert!(!f.dest.join(format!("conversations/{ID}.db")).exists());
    assert!(!f.dest.join(format!("brain/{ID}")).exists());
}

#[test]
fn unified_credential_artifacts_are_rejected_even_in_nested_brain_data() {
    let f = Fixture::new();
    for name in [
        "antigravity-oauth-token-unified",
        "jetski-standalone-oauth-token-unified",
        "antigravity-unified-session",
        "credential-user-scope",
    ] {
        let artifact = f.src.join(format!("brain/{ID}/nested/{name}"));
        atomic_write(&artifact, b"synthetic private artifact").unwrap();
        assert_eq!(f.copy(false).unwrap_err().exit_code() as i32, 3);
        fs::remove_file(artifact).unwrap();
        assert_eq!(f.count("conversation_summaries", ID), 0);
        assert!(!f.dest.join(format!("brain/{ID}")).exists());
    }
}

#[test]
fn empty_target_is_bootstrapped_and_a_crash_marker_blocks_reentry() {
    let f = Fixture::new();
    fs::remove_file(f.dest.join(SUMMARY)).unwrap();
    let marker = f.dest.parent().unwrap().join(HANDOFF_PENDING);
    atomic_write(
        &marker,
        br#"{"action":"copy","stage":".acct-stage-temporary"}"#,
    )
    .unwrap();
    assert!(matches!(f.copy(false), Err(CoreError::RecoveryRequired(_))));
    assert!(!f.dest.join(SUMMARY).exists());
    assert!(
        super::super::prepare_run(&f.paths, &AgyStore::new(&f.paths), RunTarget::Alias("pro"))
            .is_err()
    );
    fs::remove_file(&marker).unwrap();
    f.copy(false).unwrap();
    assert_eq!(f.count("conversation_summaries", ID), 1);
    assert_eq!(f.count("conversation_parents", ID), 1);
    assert!(!marker.exists());
    f.copy(true).unwrap();
    assert_eq!(f.count("conversation_summaries", ID), 0);
    assert!(!marker.exists());
}

#[test]
fn only_receipted_history_can_resume_on_the_consumer_route_even_after_a_new_turn() {
    let f = Fixture::new();
    let resolve = || transfer(&f.paths, "project", "pro", ID, Action::Resolve, true);
    let planned = resolve().unwrap();
    assert_eq!(planned["migrated"], false);
    assert!(transfer(&f.paths, "pro", "project", ID, Action::Copy, true).is_err());
    let copy = f.copy(false).unwrap();
    assert_ne!(planned["slot"], copy["slot"]);
    let history = f.dest.join(format!("conversations/{ID}.db"));
    Connection::open(&history)
        .unwrap()
        .execute("INSERT INTO steps VALUES('new turn')", [])
        .unwrap();
    let next = resolve().unwrap();
    assert_eq!(next["slot"], copy["slot"]);
    assert_eq!(next["migrated"], true);
    let receipt = f.dest.join(format!(".acct-handoff-{ID}"));
    atomic_write(&receipt, br#"{"source":"wrong"}"#).unwrap();
    assert!(resolve().is_err());
    fs::remove_file(&receipt).unwrap();
    assert!(resolve().is_err());
    assert!(history.exists());
}

#[test]
fn a_route_needs_exactly_one_summary_and_no_other_cascade() {
    let f = Fixture::new();
    let resolve = || transfer(&f.paths, "project", "pro", ID, Action::Resolve, true);
    f._db
        .execute("INSERT INTO trajectory_meta VALUES(?1)", [OTHER])
        .unwrap();
    assert!(resolve().is_err());
    assert!(f.copy(false).is_err());
    f._db
        .execute("DELETE FROM trajectory_meta WHERE cascade_id=?1", [OTHER])
        .unwrap();
    f.copy(false).unwrap();
    Connection::open(f.dest.join(SUMMARY))
        .unwrap()
        .execute(
            "DELETE FROM conversation_summaries WHERE conversation_id=?1",
            [ID],
        )
        .unwrap();
    assert!(resolve().is_err());
}
