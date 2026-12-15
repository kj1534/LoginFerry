//! A desktop interruption may be continued with one explicit follow-up. Never
//! edit creator metadata, copy a thread across homes or replay its original input.
use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};

use acct_protocol::{
    DesktopResumeCandidate, DesktopResumeData, DesktopResumePlan, DesktopResumeSkipped,
};
use chrono::{DateTime, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{
    identity::{parse_auth, Identity},
    isolated_env,
    quota::{resolve_codex, FILE_AUTH},
    service::Service,
};
use crate::{
    journal::home_string,
    paths::Paths,
    process::{background, command_for},
    vault::{
        atomic_write, check_file, encode_json, read_bytes, reject_reparse_or_symlink, OperationLock,
    },
    CoreError,
};

const FOLLOW_UP: &str = concat!(
    "Continue the interrupted task from the last confirmed state. Check the current progress first. ",
    "Do not repeat completed actions or actions with an uncertain outcome."
);
const RECENT_SECS: i64 = 24 * 60 * 60;

struct Turn {
    choice: DesktopResumeCandidate,
    path: PathBuf,
    offset: u64,
}

fn uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn valid_turn(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn recent_files(home: &Path) -> Result<Vec<(String, PathBuf)>, CoreError> {
    let root = home.join("sessions");
    reject_reparse_or_symlink(&root)?;
    if !root.try_exists()? {
        return Ok(vec![]);
    }
    let mut files = Vec::new();
    let mut dirs = vec![(root, 0)];
    let mut visited = 0;
    while let Some((dir, depth)) = dirs.pop() {
        reject_reparse_or_symlink(&dir)?;
        for entry in fs::read_dir(dir)? {
            visited += 1;
            if visited > 50_000 {
                return Err(CoreError::blocked(
                    "Too many local rollouts to identify an interrupted turn safely",
                ));
            }
            let entry = entry?;
            let kind = entry.file_type()?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if depth < 3
                && kind.is_dir()
                && name.len() <= 4
                && name.bytes().all(|b| b.is_ascii_digit())
            {
                dirs.push((entry.path(), depth + 1));
                continue;
            }
            if !kind.is_file() || !name.starts_with("rollout-") {
                continue;
            }
            let Some(stem) = name.strip_suffix(".jsonl") else {
                continue;
            };
            let Some(id) = stem
                .get(stem.len().saturating_sub(36)..)
                .filter(|s| uuid(s))
            else {
                continue;
            };
            let modified = entry.metadata()?.modified()?;
            if modified
                .elapsed()
                .is_ok_and(|age| age.as_secs() <= RECENT_SECS as u64)
            {
                files.push((modified, id.to_owned(), entry.path()));
            }
        }
    }
    files.sort_unstable_by(|a, b| b.cmp(a));
    Ok(files
        .into_iter()
        .take(32)
        .map(|(_, id, path)| (id, path))
        .collect())
}

fn receipt(service: &Service, thread: &str, turn: &str) -> PathBuf {
    let digest = Sha256::digest(format!("{thread}/{turn}"));
    service
        .data
        .join("desktop-resume")
        .join(format!("{digest:x}.submitted"))
}

struct Context<'a> {
    service: &'a Service,
    source: &'a Identity,
    destination: &'a Identity,
    target: &'a str,
}

impl Context<'_> {
    fn inspect(&self, id: &str, path: PathBuf) -> Result<Option<Turn>, &'static str> {
        const UNKNOWN: &str = "turn_unconfirmed";
        let bytes = read_bytes(&path, false)
            .map_err(|_| UNKNOWN)?
            .ok_or(UNKNOWN)?;
        let mut lines = bytes.split(|b| *b == b'\n').filter(|line| !line.is_empty());
        let meta: Value =
            serde_json::from_slice(lines.next().ok_or(UNKNOWN)?).map_err(|_| UNKNOWN)?;
        if meta["type"] != "session_meta" {
            return Err("unsupported_session");
        }
        let meta = &meta["payload"];
        let origin = meta["originator"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if meta["source"] != "vscode"
            || !matches!(
                origin.as_str(),
                "codex desktop" | "codex_desktop" | "codex app" | "codex-app"
            )
        {
            return Ok(None);
        }
        // Desktop can append accounting and settings records after a terminal
        // event. Anything else may indicate new work, including an unfinished turn.
        let end = loop {
            let row: Value =
                serde_json::from_slice(lines.next_back().ok_or(UNKNOWN)?).map_err(|_| UNKNOWN)?;
            match (row["type"].as_str(), row["payload"]["type"].as_str()) {
                (Some("token_usage_record"), _)
                | (Some("event_msg"), Some("token_count" | "thread_settings_applied")) => continue,
                (Some("event_msg"), _) => break row,
                _ => return Err(UNKNOWN),
            }
        };
        let abort = &end["payload"];
        if matches!(
            abort["type"].as_str(),
            Some("task_complete" | "turn_complete")
        ) {
            return Ok(None);
        }
        if meta["id"] != id
            || meta.get("session_id").is_some_and(|session| session != id)
            || !meta["parent_thread_id"].is_null()
            || !meta["forked_from_id"].is_null()
            || !meta["history_base"].is_null()
            || meta
                .get("attached_thread")
                .is_some_and(|flag| flag != false)
        {
            return Err("unsupported_session");
        }
        let (Some(user), Some(account)) = (
            meta["creator_user_id"].as_str(),
            meta["creator_account_id"].as_str(),
        ) else {
            return Err("identity_unknown");
        };
        // The desktop can keep using a thread after a switch. Its creator
        // stays fixed. Accept one complete identity, never a mix of two.
        // Native CLI resume enforces its own account policy for an explicit
        // thread ID. The list filter's account_scoped flag cannot predict it.
        if ![self.source, self.destination]
            .iter()
            .any(|owner| user == owner.user_id && account == owner.account_id)
        {
            return Err("identity_mismatch");
        }
        if abort["type"] != "turn_aborted"
            || abort["reason"] != "interrupted"
            || bytes.last() != Some(&b'\n')
        {
            return Err(UNKNOWN);
        }
        let turn = abort["turn_id"]
            .as_str()
            .filter(|id| valid_turn(id))
            .ok_or(UNKNOWN)?;
        let interrupted = end["timestamp"].as_str().ok_or(UNKNOWN)?;
        let age = Utc::now().timestamp()
            - DateTime::parse_from_rfc3339(interrupted)
                .map_err(|_| UNKNOWN)?
                .timestamp();
        if !(0..=RECENT_SECS).contains(&age) {
            return Ok(None);
        }
        let mut started = false;
        let mut cwd = meta["cwd"].as_str().unwrap_or_default().to_owned();
        let mut context = false;
        for line in lines.rev() {
            let row: Value = serde_json::from_slice(line).map_err(|_| UNKNOWN)?;
            let payload = &row["payload"];
            match row["type"].as_str() {
                Some("event_msg") => match payload["type"].as_str() {
                    Some("task_started" | "turn_started") => {
                        started = payload["turn_id"] == turn;
                        break;
                    }
                    Some(
                        "task_complete" | "turn_complete" | "turn_aborted" | "thread_rolled_back",
                    ) => return Err(UNKNOWN),
                    _ => {}
                },
                Some("turn_context") if !context => {
                    if payload.get("turn_id").is_some_and(|t| t != turn) {
                        return Err(UNKNOWN);
                    }
                    if let Some(dir) = payload["cwd"].as_str() {
                        cwd = dir.to_owned();
                    }
                    context = true;
                }
                Some("session_meta") => return Err("unsupported_session"),
                _ => {}
            }
        }
        if !started {
            return Err(UNKNOWN);
        }
        let dir = Path::new(&cwd);
        if !dir.is_absolute()
            || cwd.starts_with("\\\\")
            || cwd.starts_with("//")
            || cwd.chars().any(char::is_control)
            || !dir.is_dir()
            || reject_reparse_or_symlink(dir).is_err()
        {
            return Err("workdir_unavailable");
        }
        let mark = receipt(self.service, id, turn);
        check_file(&mark).map_err(|_| UNKNOWN)?;
        if mark.try_exists().map_err(|_| UNKNOWN)? {
            return Err("already_submitted");
        }
        let mut digest = Sha256::new();
        digest.update(
            encode_json(&(
                self.source.owner(),
                self.destination.owner(),
                self.target,
                home_string(&self.service.home),
                home_string(&path),
            ))
            .map_err(|_| UNKNOWN)?,
        );
        digest.update(&bytes);
        Ok(Some(Turn {
            choice: DesktopResumeCandidate {
                thread_id: id.into(),
                turn_id: turn.into(),
                cwd,
                interrupted_at: interrupted.into(),
                reason: "interrupted".into(),
                confirmation: format!("{:x}", digest.finalize()),
            },
            path,
            offset: bytes.len() as u64,
        }))
    }
}

pub fn plan(paths: &Paths, target: &str) -> Result<DesktopResumePlan, CoreError> {
    plan_for(&Service::from_paths(paths)?, target)
}

pub(super) fn plan_for(service: &Service, target: &str) -> Result<DesktopResumePlan, CoreError> {
    let _lock = OperationLock::acquire_existing_shared(&service.data)?;
    service.journal().require_clear()?;
    let source = service
        .current()?
        .ok_or_else(|| CoreError::blocked("Sign in to the source desktop account first"))?;
    let destination = service.verify(target)?;
    if source.owner() == destination.owner() {
        return Err(CoreError::blocked("Select a different desktop account"));
    }
    let ctx = Context {
        service,
        source: &source,
        destination: &destination,
        target,
    };
    let mut result = DesktopResumePlan {
        target_alias: target.into(),
        candidates: vec![],
        skipped: vec![],
    };
    for (id, path) in recent_files(&service.home)? {
        match ctx.inspect(&id, path) {
            Ok(Some(turn)) => result.candidates.push(turn.choice),
            Ok(None) => {}
            Err(reason) => result.skipped.push(DesktopResumeSkipped {
                thread_id: id,
                reason: reason.into(),
            }),
        }
    }
    Ok(result)
}

pub fn execute(
    paths: &Paths,
    target: &str,
    thread: &str,
    turn: &str,
    confirmation: &str,
) -> Result<DesktopResumeData, CoreError> {
    execute_with(
        &Service::from_paths(paths)?,
        target,
        thread,
        turn,
        confirmation,
        None,
    )
}

pub(super) fn execute_with(
    service: &Service,
    target: &str,
    thread: &str,
    turn: &str,
    confirmation: &str,
    binary: Option<&Path>,
) -> Result<DesktopResumeData, CoreError> {
    let stale = || {
        CoreError::blocked("The account change or interrupted turn is no longer eligible. Do not resubmit an uncertain turn")
    };
    let _lock = OperationLock::acquire(&service.data)?;
    let journal = service.journal();
    journal.require_clear()?;
    let record = journal.recent_switch()?;
    let auth = read_bytes(&service.home.join("auth.json"), false)?.expect("required file");
    let destination = service.verify(target)?;
    let source = parse_auth(record.old.auth.as_deref().ok_or_else(stale)?)?;
    if record.version != 2
        || record.home != home_string(&service.home)
        || record.new.auth.as_ref() != Some(&auth)
        || parse_auth(&auth)?.owner() != destination.owner()
        || source.owner() == destination.owner()
    {
        return Err(stale());
    }
    let ctx = Context {
        service,
        source: &source,
        destination: &destination,
        target,
    };
    let mut files = recent_files(&service.home)?
        .into_iter()
        .filter(|(id, _)| id == thread);
    let (_, path) = files.next().ok_or_else(stale)?;
    if files.next().is_some() {
        return Err(stale());
    }
    let chosen = ctx
        .inspect(thread, path)
        .map_err(|_| stale())?
        .ok_or_else(stale)?;
    if chosen.choice.turn_id != turn || chosen.choice.confirmation != confirmation {
        return Err(stale());
    }
    let program = resolve_codex(binary)?;
    let mut command = command_for(program.as_os_str());
    isolated_env(&mut command, &service.home);
    background(&mut command);
    command
        .current_dir(&chosen.choice.cwd)
        .args([
            "-c", FILE_AUTH, "exec", "--json", "resume", thread, FOLLOW_UP,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    service.require_closed()?;
    if fs::metadata(&chosen.path)?.len() != chosen.offset
        || read_bytes(&service.home.join("auth.json"), false)?.as_ref() != Some(&auth)
    {
        return Err(stale());
    }
    // Mark before spawning. A crash between dispatch and acknowledgement
    // must never cause a duplicate follow-up.
    atomic_write(&receipt(service, thread, turn), b"submitted\n")?;
    let mut child = command.spawn().map_err(|_| {
        CoreError::CommandFailed(
            "Could not start the selected follow-up. Its receipt prevents an automatic retry"
                .into(),
        )
    })?;
    let deadline = Instant::now() + Duration::from_secs(4);
    let confirmed = loop {
        if has_new_turn(&chosen).unwrap_or(false) {
            break true;
        }
        if child.try_wait()?.is_some() || Instant::now() >= deadline {
            break has_new_turn(&chosen).unwrap_or(false);
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    Ok(DesktopResumeData {
        thread_id: thread.into(),
        turn_id: turn.into(),
        confirmed,
    })
}

fn has_new_turn(turn: &Turn) -> Result<bool, CoreError> {
    check_file(&turn.path)?;
    let mut file = File::open(&turn.path)?;
    file.seek(SeekFrom::Start(turn.offset))?;
    let mut raw = Vec::new();
    file.take(1024 * 1024).read_to_end(&mut raw)?;
    Ok(raw.split(|b| *b == b'\n').any(|line| {
        let Ok(row) = serde_json::from_slice::<Value>(line) else {
            return false;
        };
        row["type"] == "event_msg"
            && matches!(
                row["payload"]["type"].as_str(),
                Some("task_started" | "turn_started")
            )
            && row["payload"]["turn_id"]
                .as_str()
                .is_some_and(|id| valid_turn(id) && id != turn.choice.turn_id)
    }))
}
