//! A desktop interruption may be continued with one explicit follow-up. Never
//! edit creator metadata, copy a thread across homes or replay its original input.
use std::{
    collections::BTreeSet,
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
mod native_receipt;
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
    process::background_handoff,
    vault::{
        atomic_write, check_file, encode_json, read_bytes, reject_reparse_or_symlink, OperationLock,
    },
    CoreError,
};

pub(super) const FOLLOW_UP: &str = concat!(
    "Continue the interrupted task from the last confirmed state. Check the current progress first. ",
    "Do not repeat completed actions or actions with an uncertain outcome."
);
const RECENT_SECS: i64 = 24 * 60 * 60;

struct Turn {
    choice: DesktopResumeCandidate,
    path: PathBuf,
    offset: u64,
    prefix_digest: [u8; 32],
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

fn local_workdir(path: &Path, spelling: &str) -> bool {
    if !path.is_absolute() || spelling.chars().any(char::is_control) {
        return false;
    }
    // Windows canonicalization can yield \\?\C:\... for a local drive.
    // Accept only disk prefixes, never UNC, device or verbatim UNC paths.
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        matches!(
            path.components().next(),
            Some(Component::Prefix(prefix))
                if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        )
    }
    #[cfg(not(windows))]
    {
        !spelling.starts_with("//") && !spelling.starts_with("\\\\")
    }
}

struct RecentRollouts {
    paths: Vec<(String, PathBuf)>,
    ambiguous: BTreeSet<String>,
}

fn recent_files(home: &Path) -> Result<RecentRollouts, CoreError> {
    let root = home.join("sessions");
    reject_reparse_or_symlink(&root)?;
    if !root.try_exists()? {
        return Ok(RecentRollouts {
            paths: vec![],
            ambiguous: BTreeSet::new(),
        });
    }
    let mut files = Vec::new();
    let mut seen = BTreeSet::new();
    let mut ambiguous = BTreeSet::new();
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
            if !name.starts_with("rollout-") {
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
            // The native explicit-ID lookup can encounter duplicate rollouts,
            // even if one is older than our candidate horizon. Never choose
            // either path by recency when the identifier is ambiguous.
            let key = id.to_ascii_lowercase();
            if !seen.insert(key.clone()) || !kind.is_file() {
                ambiguous.insert(key);
            }
            if !kind.is_file() {
                continue;
            }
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
    Ok(RecentRollouts {
        paths: files
            .into_iter()
            .take(32)
            .map(|(_, id, path)| (id, path))
            .collect(),
        ambiguous,
    })
}

pub(super) fn receipt(service: &Service, thread: &str, turn: &str) -> PathBuf {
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
    submitted: bool,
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
        if abort
            .get("root_turn_id")
            .is_some_and(|root| !root.is_null() && root != turn)
        {
            return Err(UNKNOWN);
        }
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
                        started = payload["turn_id"] == turn
                            && payload
                                .get("root_turn_id")
                                .is_none_or(|root| root.is_null() || root == turn);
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
        if !local_workdir(dir, &cwd) || !dir.is_dir() || reject_reparse_or_symlink(dir).is_err() {
            return Err("workdir_unavailable");
        }
        let mark = receipt(self.service, id, turn);
        check_file(&mark).map_err(|_| UNKNOWN)?;
        if mark.try_exists().map_err(|_| UNKNOWN)? && !self.submitted {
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
            prefix_digest: Sha256::digest(&bytes).into(),
        }))
    }
}

pub fn plan(paths: &Paths, target: &str) -> Result<DesktopResumePlan, CoreError> {
    plan_for(&Service::from_paths(paths)?, target)
}

pub(super) fn plan_for(service: &Service, target: &str) -> Result<DesktopResumePlan, CoreError> {
    let _lock = OperationLock::acquire_existing_shared(&service.data)?;
    let native = service.native_observe(false)?;
    native.require_clear()?;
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
        submitted: false,
    };
    let mut result = DesktopResumePlan {
        target_alias: target.into(),
        candidates: vec![],
        skipped: vec![],
    };
    let recent = recent_files(&service.home)?;
    let mut reported = BTreeSet::new();
    for (id, path) in recent.paths {
        let key = id.to_ascii_lowercase();
        if recent.ambiguous.contains(&key) {
            if reported.insert(key) {
                result.skipped.push(DesktopResumeSkipped {
                    thread_id: id,
                    reason: "ambiguous_rollout".into(),
                });
            }
            continue;
        }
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
    #[cfg(test)]
    if let Some(binary) = binary {
        return execute_fixture(service, target, thread, turn, confirmation, binary);
    }
    if binary.is_some() {
        return Err(super::resume_lease::blocked());
    }
    execute_supervised(service, target, thread, turn, confirmation)
}

fn validate_selection(
    service: &Service,
    target: &str,
    thread: &str,
    turn: &str,
    confirmation: &str,
    submitted: bool,
) -> Result<(Turn, Vec<u8>), CoreError> {
    let stale = || {
        CoreError::blocked(
            "The account change or interrupted turn is no longer eligible. Do not resubmit an uncertain turn",
        )
    };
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
        submitted,
    };
    let recent = recent_files(&service.home)?;
    if recent.ambiguous.contains(&thread.to_ascii_lowercase()) {
        return Err(stale());
    }
    let mut files = recent.paths.into_iter().filter(|(id, _)| id == thread);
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
    service.require_closed()?;
    // Re-scan identifiers and rehash the entire selected rollout after checking
    // clients are closed. An equal length alone cannot establish that the
    // same terminal event and unchanged turn still belong to this plan.
    let latest = recent_files(&service.home)?;
    if latest.ambiguous.contains(&thread.to_ascii_lowercase())
        || !latest
            .paths
            .iter()
            .any(|(id, path)| id == thread && path == &chosen.path)
        || !ctx
            .inspect(thread, chosen.path.clone())
            .ok()
            .flatten()
            .is_some_and(|current| {
                current.choice == chosen.choice && current.prefix_digest == chosen.prefix_digest
            })
        || read_bytes(&service.home.join("auth.json"), false)?.as_ref() != Some(&auth)
    {
        return Err(stale());
    }
    Ok((chosen, auth))
}

fn configure_native_command(
    command: &mut std::process::Command,
    service: &Service,
    chosen: &Turn,
    thread: &str,
) {
    isolated_env(command, &service.home);
    command
        .env_remove("LOGIN_FERRY_LOCAL_HANDOFF")
        .current_dir(&chosen.choice.cwd)
        .args([
            "-c", FILE_AUTH, "exec", "--json", "resume", thread, FOLLOW_UP,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
}

// Only the pre-existing synthetic fixture tests may run a short fake wrapper
// directly. No user-facing API supplies an alternate process or bypasses the lease.
#[cfg(test)]
fn execute_fixture(
    service: &Service,
    target: &str,
    thread: &str,
    turn: &str,
    confirmation: &str,
    binary: &Path,
) -> Result<DesktopResumeData, CoreError> {
    let _lock = OperationLock::acquire(&service.data)?;
    let native = service.native_acquire(false)?;
    native.require_clear()?;
    let (chosen, _) = validate_selection(service, target, thread, turn, confirmation, false)?;
    let program = resolve_codex(Some(binary))?;
    let mut command = crate::process::command_for(program.as_os_str());
    configure_native_command(&mut command, service, &chosen, thread);
    background_handoff(&mut command)?;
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
        // Even if some records were appended, an already-observed native
        // failure does not confirm this follow-up. Never start it again.
        if let Some(status) = child.try_wait()? {
            break status.success() && has_new_turn(&chosen).unwrap_or(false);
        }
        if has_new_turn(&chosen).unwrap_or(false) {
            break child.try_wait()?.is_none_or(|status| status.success());
        }
        if Instant::now() >= deadline {
            break false;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    Ok(DesktopResumeData {
        thread_id: thread.into(),
        turn_id: turn.into(),
        confirmed,
        grant_release_eligible: None,
        dispatch_state: Some(if confirmed {
            acct_protocol::DesktopResumeDispatchState::FollowUpObserved
        } else {
            acct_protocol::DesktopResumeDispatchState::Unknown
        }),
    })
}

fn grant_fingerprint(auth: &[u8]) -> Result<crate::grant_use::Fingerprint, CoreError> {
    crate::grant_use::Fingerprint::from_codex_auth(auth)
}

fn submitted_bytes(id: &str) -> Vec<u8> {
    format!("submitted\n{id}\n").into_bytes()
}

fn execute_supervised(
    service: &Service,
    target: &str,
    thread: &str,
    turn: &str,
    confirmation: &str,
) -> Result<DesktopResumeData, CoreError> {
    use super::resume_lease::{self as lease, Failure, Lease, LeasePhase};
    use crate::{
        grant_use::{GrantUse, Provider},
        native_lock::object_fingerprint,
        process::{resume_child_identity, resume_self_identity},
    };
    let legacy = OperationLock::acquire(&service.data)?;
    let native = lease::acquire(service)?;
    lease::check_new(service, &native)?;
    let auth_generation = crate::native_lock::marker_version(&service.home.join("auth.json"))?
        .ok_or_else(lease::blocked)?;
    let journal_generation = service.journal().switch_generation()?;
    let (chosen, auth) = validate_selection(service, target, thread, turn, confirmation, false)?;
    if service.journal().switch_generation()? != journal_generation
        || crate::native_lock::marker_version(&service.home.join("auth.json"))?
            != Some(auth_generation)
    {
        return Err(lease::blocked());
    }
    let program = resolve_codex(None)?;
    let verified = lease::VerifiedProgram::open(&program)?;
    let version = verified.version;
    let grant_release_eligible = verified.grant_release_eligible;
    drop(verified);
    let grant = GrantUse::acquire(
        &service.data,
        service.native_fixture_home()?,
        Provider::Codex,
        grant_fingerprint(&auth)?,
    )?;
    let context = lease::context()?;
    let caller = resume_self_identity()?;
    let worker = lease::PinnedExecutable::open(&std::env::current_exe()?)?;
    let mut command = worker.command()?;
    background_handoff(&mut command)?;
    let mut record = Lease {
        version: 2,
        id: lease::random_id()?,
        phase: LeasePhase::Prepared,
        failure: None,
        created_at: lease::now()?,
        target: target.into(),
        thread: thread.into(),
        turn: turn.into(),
        confirmation: confirmation.into(),
        home: object_fingerprint(&service.home)?,
        data: object_fingerprint(&service.data)?,
        cwd: object_fingerprint(Path::new(&chosen.choice.cwd))?,
        auth: Sha256::digest(&auth).into(),
        program: version,
        grant_release_eligible: Some(grant_release_eligible),
        context,
        supervisor: None,
        child: None,
        confirmed: false,
        prefix: Some((chosen.offset, chosen.prefix_digest)),
        journal_generation: Some(journal_generation),
        grant_generation: None,
        fence_generation: None,
        auth_generation: Some(auth_generation),
        rollout_object: Some(rollout_object(&File::open(&chosen.path)?)?),
        observed_turn: None,
        native_succeeded: false,
        tree_ended: false,
        original_grant_released: None,
    };
    // Prepare and fence before publishing the one-shot receipt. A partially
    // written fence never enables dispatch (the worker requires the complete pair).
    lease::save(service, &record)?;
    native.mark_pending()?;
    let fence = lease::require_complete(&native)?;
    record.fence_generation = Some(fence);
    atomic_write(
        &receipt(service, thread, turn),
        &submitted_bytes(&record.id),
    )?;
    record.phase = LeasePhase::DispatchPending;
    lease::save(service, &record)?;
    command
        .arg("--data-dir")
        .arg(&service.data)
        .arg("--codex-home")
        .arg(&service.home)
        .args(["jobs", "resume-supervise", &record.id])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let not_started = || DesktopResumeData {
        thread_id: thread.into(),
        turn_id: turn.into(),
        confirmed: false,
        dispatch_state: Some(acct_protocol::DesktopResumeDispatchState::NotStarted),
        grant_release_eligible: Some(grant_release_eligible),
    };
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(_) => {
            lease::abort_before_native(
                service,
                &native,
                &mut record,
                fence,
                Failure::SupervisorStartFailed,
            )?;
            return Ok(not_started());
        }
    };
    // Worker cannot pass Armed until it proves the exact generation assigned
    // here. Even if its OS process exists, no provider can start before this.
    let supervisor = match resume_child_identity(&child) {
        Ok(value) => value,
        Err(_) => {
            lease::abort_before_native(
                service,
                &native,
                &mut record,
                fence,
                Failure::SupervisorIdentityUnconfirmed,
            )?;
            return Ok(not_started());
        }
    };
    if supervisor.image != caller.image || supervisor.principal != caller.principal {
        lease::abort_before_native(
            service,
            &native,
            &mut record,
            fence,
            Failure::SupervisorIdentityUnconfirmed,
        )?;
        return Ok(not_started());
    }
    record.supervisor = Some(supervisor);
    drop(worker);
    record.phase = LeasePhase::Armed;
    lease::save(service, &record)?;
    drop(grant);
    drop(native);
    drop(legacy);
    // The launcher waits only for a bounded receipt observation, not completion.
    // No force-close of the supervisor, no re-dispatch after timeout.
    let deadline = Instant::now() + Duration::from_secs(4);
    use acct_protocol::DesktopResumeDispatchState as Dispatch;
    let dispatch = loop {
        if let Ok(Some(current)) = lease::load(service) {
            if current.id != record.id {
                break Dispatch::Unknown;
            }
            match current.phase {
                LeasePhase::AbortedBeforeNative => break Dispatch::NotStarted,
                _ if current.confirmed => break Dispatch::FollowUpObserved,
                LeasePhase::Running | LeasePhase::Ended if current.child.is_some() => {
                    break Dispatch::NativeStarted
                }
                LeasePhase::Released => break Dispatch::Unknown,
                _ => {}
            }
        }
        if child.try_wait()?.is_some() || Instant::now() >= deadline {
            break match lease::load(service) {
                Ok(Some(current)) if current.id == record.id => match current.phase {
                    LeasePhase::AbortedBeforeNative => Dispatch::NotStarted,
                    _ if current.confirmed => Dispatch::FollowUpObserved,
                    LeasePhase::Running | LeasePhase::Ended if current.child.is_some() => {
                        Dispatch::NativeStarted
                    }
                    _ => Dispatch::SupervisorDispatched,
                },
                _ => Dispatch::Unknown,
            };
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    Ok(DesktopResumeData {
        thread_id: thread.into(),
        turn_id: turn.into(),
        confirmed: dispatch == Dispatch::FollowUpObserved,
        dispatch_state: Some(dispatch),
        grant_release_eligible: Some(grant_release_eligible),
    })
}

/// Hidden CLI worker. The only argument is an opaque local lease ID; no arbitrary
/// command or credential is accepted. A replay, ad hoc invocation or different
/// executable generation cannot claim a prepared record.
pub fn supervise(paths: &Paths, id: &str) -> Result<(), CoreError> {
    use super::resume_lease::{self as lease, Failure, LeasePhase};
    use crate::{
        grant_use::{GrantUse, Provider},
        native_lock::object_fingerprint,
        process::{
            resume_child_identity, resume_prepare_tree, resume_self_identity,
            spawn_background_evidenced, SpawnFailure,
        },
    };
    // Hidden CLI dispatch bypasses the outer public-command gate. This worker
    // acquires its own shared Codex maintenance guard and retains it until the
    // full owned native process tree exits (or the lease remains uncertain).
    let _maintenance = crate::maintenance_cli::managed_run_guard(
        paths,
        acct_protocol::maintenance_cli::CliTool::Codex,
    )?;
    let service = Service::from_paths(paths)?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let (legacy, native) = loop {
        match OperationLock::acquire(&service.data)
            .and_then(|legacy| lease::acquire(&service).map(|native| (legacy, native)))
        {
            Ok(value) => break value,
            Err(CoreError::PreflightBlocked { message, .. })
                if message == "Another account operation is already running"
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(error) => return Err(error),
        }
    };
    let mut record = lease::load(&service)?.ok_or_else(lease::blocked)?;
    let fence = lease::require_complete(&native)?;
    if record.fence_generation != Some(fence) {
        return Err(lease::blocked());
    }
    lease::validate_context(&service, &record)?;
    if !lease::can_claim(&record, id, &resume_self_identity()?, lease::now()?) {
        return Err(lease::blocked());
    }
    // Only the exact claimed worker may publish a failure or terminal abort.
    // The macro evaluates the attempted check before mutably borrowing record.
    macro_rules! pre {
        ($check:expr,$reason:expr) => {{
            match $check {
                Ok(value) => value,
                Err(_) => {
                    lease::abort_before_native(&service, &native, &mut record, fence, $reason)?;
                    return Err(lease::not_started());
                }
            }
        }};
    }
    let (chosen, auth) = pre!(
        validate_selection(
            &service,
            &record.target,
            &record.thread,
            &record.turn,
            &record.confirmation,
            true
        ),
        Failure::SelectionChanged
    );
    let program = pre!(
        resolve_codex(None).and_then(|path| lease::VerifiedProgram::open(&path)),
        Failure::ProgramUnavailableOrChanged
    );
    let version = program.version;
    let grant = pre!(grant_fingerprint(&auth), Failure::GrantUnavailable);
    let mut grant_use = pre!(
        GrantUse::acquire(
            &service.data,
            service.native_fixture_home()?,
            Provider::Codex,
            grant
        ),
        Failure::GrantUnavailable
    );
    let submitted = pre!(
        read_bytes(&receipt(&service, &record.thread, &record.turn), false),
        Failure::ReceiptOrNativeVersionChanged
    );
    let cwd = pre!(
        object_fingerprint(Path::new(&chosen.choice.cwd)),
        Failure::ReceiptOrNativeVersionChanged
    );
    if submitted.as_deref() != Some(submitted_bytes(id).as_slice())
        || record.auth != <[u8; 32]>::from(Sha256::digest(&auth))
        || record.program != version
        || record.grant_release_eligible != Some(program.grant_release_eligible)
        || record.cwd != cwd
    {
        pre!(
            Err::<(), _>(lease::blocked()),
            Failure::ReceiptOrNativeVersionChanged
        );
    }
    pre!(resume_prepare_tree(), Failure::ProcessBoundaryUnavailable);
    let mut command = pre!(program.command(), Failure::ProcessBoundaryUnavailable);
    configure_native_command(&mut command, &service, &chosen, &record.thread);
    command.stdout(Stdio::piped());
    let (latest, latest_auth) = pre!(
        validate_selection(
            &service,
            &record.target,
            &record.thread,
            &record.turn,
            &record.confirmation,
            true
        ),
        Failure::SelectionChanged
    );
    let cwd = pre!(
        object_fingerprint(Path::new(&chosen.choice.cwd)),
        Failure::ReceiptOrNativeVersionChanged
    );
    if latest.choice != chosen.choice
        || latest.prefix_digest != chosen.prefix_digest
        || latest_auth != auth
        || cwd != record.cwd
    {
        pre!(
            Err::<(), _>(lease::blocked()),
            Failure::ReceiptOrNativeVersionChanged
        );
    }
    if Some(pre!(
        service.journal().switch_generation(),
        Failure::ReceiptOrNativeVersionChanged
    )) != record.journal_generation
    {
        pre!(
            Err::<(), _>(lease::blocked()),
            Failure::ReceiptOrNativeVersionChanged
        );
    }
    if record.auth_generation.is_none()
        || pre!(
            crate::native_lock::marker_version(&service.home.join("auth.json")),
            Failure::ReceiptOrNativeVersionChanged
        ) != record.auth_generation
        || pre!(
            File::open(&chosen.path)
                .map_err(CoreError::from)
                .and_then(|f| rollout_object(&f)),
            Failure::ReceiptOrNativeVersionChanged
        ) != record.rollout_object.ok_or_else(lease::blocked)?
    {
        pre!(
            Err::<(), _>(lease::blocked()),
            Failure::ReceiptOrNativeVersionChanged
        );
    }
    pre!(program.recheck(), Failure::ProgramUnavailableOrChanged);
    // A failure publishing the grant fence is known pre-native. The grant
    // primitive itself retains any possibly published marker; do not clear it.
    pre!(grant_use.begin(), Failure::GrantFenceUnavailable);
    record.grant_generation = Some(grant_use.generation().ok_or_else(lease::blocked)?);
    record.phase = LeasePhase::LaunchPending;
    lease::save(&service, &record)?;
    let mut child = match spawn_background_evidenced(&mut command) {
        Ok(value) => value,
        Err(SpawnFailure::NotStarted(error)) => {
            let reason = if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) {
                Failure::ProgramUnavailableOrChanged
            } else {
                Failure::ProcessBoundaryUnavailable
            };
            // No native dispatch, but the exact old auth version and original
            // scope must still be present before cancelling the held grant.
            if read_bytes(&service.home.join("auth.json"), false)?.as_deref()
                != Some(auth.as_slice())
            {
                return Err(lease::blocked());
            }
            lease::record_definite_not_started(&service, &native, &mut record, fence, reason)?;
            verify_resume_receipt(&service, &record)?;
            if read_bytes(&service.home.join("auth.json"), false)?.as_deref()
                != Some(auth.as_slice())
            {
                return Err(lease::blocked());
            }
            lease::verify_original(&service, &native, &record, fence)?;
            check_switch_generation(&service, &record)?;
            if record.grant_generation.is_none()
                || record.grant_generation != grant_use.generation()
            {
                return Err(lease::blocked());
            }
            if record.auth_generation.is_none()
                || crate::native_lock::marker_version(&service.home.join("auth.json"))?
                    != record.auth_generation
            {
                return Err(lease::blocked());
            }
            grant_use.cancel_before_dispatch()?;
            lease::verify_original(&service, &native, &record, fence)?;
            record.original_grant_released = Some(true);
            lease::save(&service, &record)?;
            lease::verify_original(&service, &native, &record, fence)?;
            native.clear_pending()?;
            return Err(lease::not_started());
        }
        Err(SpawnFailure::Unknown(_)) => {
            if lease::verify_original(&service, &native, &record, fence).is_ok() {
                record.failure = Some(Failure::NativeSpawnUncertain);
                let _ = lease::save(&service, &record);
            }
            return Err(lease::blocked());
        }
    };
    drop(program);
    let receipt_stream = child
        .stdout
        .take()
        .and_then(|stdout| native_receipt::start_reader(stdout, record.thread.clone()).ok());
    // Once dispatched the worker must not yield the held native and grant
    // locks before the owned tree is positively empty. Metadata publication
    // failure is uncertain and preserves both durable fences.
    let original_record = record.clone();
    let identified = resume_child_identity(&child);
    if let Ok(identity) = identified.as_ref() {
        record.child = Some(identity.clone());
        record.phase = LeasePhase::Running;
    }
    let published = identified.is_ok()
        && lease::verify_original(&service, &native, &original_record, fence).is_ok()
        && lease::save(&service, &record).is_ok();
    drop(legacy); // Do not block unrelated data-only or independent-home work for the task lifetime.
    let status = match child.wait_resume_tree() {
        Ok(value) => value,
        Err(_) => {
            if published && lease::verify_original(&service, &native, &record, fence).is_ok() {
                record.failure = Some(Failure::NativeProcessObservationUnknown);
                let _ = lease::save(&service, &record);
            }
            return Err(lease::blocked());
        }
    };
    if !published {
        return Err(lease::blocked());
    }
    // Re-acquire the data operation lock nonblocking before final readback.
    // A concurrent data-only operation is uncertainty, not permission to clear.
    let _legacy = OperationLock::acquire(&service.data).map_err(|_| lease::blocked())?;
    let evidence = rollout_evidence(
        &chosen.path,
        chosen.offset,
        chosen.prefix_digest,
        record.rollout_object,
        &chosen.choice.turn_id,
    )
    .ok()
    .flatten();
    let stream = receipt_stream
        .and_then(|rx| rx.recv_timeout(Duration::from_secs(2)).ok())
        .flatten();
    let native_ok = record.grant_release_eligible == Some(true)
        && native_completion_is_positive(
            status,
            child.positive_completion(),
            evidence.as_ref(),
            stream.as_ref(),
        );

    // Persist only non-secret observations once the tracked lifecycle is over.
    // A subsequent auth/journal readback failure cannot undo the known end,
    // but does not establish that releasing the old grant is authorized.
    lease::verify_original(&service, &native, &record, fence)?;
    record.tree_ended = true;
    record.observed_turn = evidence.as_ref().map(|(id, _)| id.clone());
    record.confirmed = record.observed_turn.is_some();
    lease::save(&service, &record)?;
    let released = match settle_grant(
        &service, &native, &record, fence, &auth, grant_use, native_ok,
    ) {
        Ok(v) => v,
        Err(_) => {
            mark_readback_failure(&service, &native, &record, fence);
            return Err(lease::blocked());
        }
    };
    lease::verify_original(&service, &native, &record, fence)?;
    record.native_succeeded = native_ok;
    record.original_grant_released = Some(released);
    if !status.success() {
        record.failure = Some(Failure::NativeExitNonzero);
    }
    record.phase = LeasePhase::Ended;
    lease::save(&service, &record)?;
    lease::verify_original(&service, &native, &record, fence)?;
    native.clear_pending()
}

fn native_completion_is_positive(
    status: std::process::ExitStatus,
    descendants_ok: bool,
    evidence: Option<&(String, bool)>,
    stream: Option<&native_receipt::Completion>,
) -> bool {
    status.success()
        && descendants_ok
        && evidence.is_some_and(|(id, complete)| *complete && stream.is_some_and(|s| s.matches(id)))
}
#[cfg(test)]
pub(super) fn synthetic_completion_with_actual_process_status(
    status: std::process::ExitStatus,
    descendants_ok: bool,
) -> bool {
    // All turn evidence is known positive; a native process/descendant
    // failure must veto it. This uses the production predicate and reducers.
    use serde_json::json;
    let rollout = [
        json!({"type":"task_started","turn_id":"new"}),
        json!({"type":"user_message","turn_id":"new","message":FOLLOW_UP}),
        json!({"type":"task_complete","turn_id":"new"}),
    ]
    .into_iter()
    .map(|payload| format!("{}\n", json!({"type":"event_msg","payload":payload})))
    .collect::<String>();
    let cli = [
        json!({"type":"thread.started","thread_id":"fixture"}),
        json!({"type":"turn.started","turn_id":"new"}),
        json!({"type":"turn.completed","usage":{"input_tokens":15,"output_tokens":4}}),
    ]
    .into_iter()
    .map(|row| format!("{row}\n"))
    .collect::<String>();
    let rx = native_receipt::start_reader(std::io::Cursor::new(cli.into_bytes()), "fixture".into())
        .unwrap();
    let stream = rx.recv_timeout(Duration::from_secs(2)).unwrap();
    native_completion_is_positive(
        status,
        descendants_ok,
        follow_up_evidence(rollout.as_bytes(), "old").as_ref(),
        stream.as_ref(),
    )
}
pub(super) fn settle_grant(
    service: &Service,
    native: &crate::native_lock::NativeLockSet,
    record: &super::resume_lease::Lease,
    fence: [u8; 32],
    original: &[u8],
    grant: crate::grant_use::GrantUse,
    positive_native: bool,
) -> Result<bool, CoreError> {
    use super::resume_lease as lease;
    let observed = verified_resume_readback(service, native, record, fence, original)?;
    if record.grant_generation.is_none() || record.grant_generation != grant.generation() {
        return Err(lease::blocked());
    }
    let auth_unchanged = record.auth_generation.is_some()
        && crate::native_lock::marker_version(&service.home.join("auth.json"))?
            == record.auth_generation;
    let released = record.grant_release_eligible == Some(true)
        && positive_native
        && auth_unchanged
        && observed == grant_fingerprint(original)?;
    grant.finish(Some(observed), released)?;
    Ok(released)
}
pub(super) fn verify_resume_receipt(
    service: &Service,
    record: &super::resume_lease::Lease,
) -> Result<(), CoreError> {
    if read_bytes(&receipt(service, &record.thread, &record.turn), false)?.as_deref()
        != Some(submitted_bytes(&record.id).as_slice())
    {
        return Err(super::resume_lease::blocked());
    }
    Ok(())
}
fn check_switch_generation(
    service: &Service,
    record: &super::resume_lease::Lease,
) -> Result<(), CoreError> {
    if Some(service.journal().switch_generation()?) != record.journal_generation {
        return Err(super::resume_lease::blocked());
    }
    Ok(())
}
fn verified_resume_readback(
    service: &Service,
    native: &crate::native_lock::NativeLockSet,
    record: &super::resume_lease::Lease,
    fence: [u8; 32],
    original: &[u8],
) -> Result<crate::grant_use::Fingerprint, CoreError> {
    use super::resume_lease as lease;
    use crate::native_lock::marker_version;
    lease::verify_original(service, native, record, fence)?;
    verify_resume_receipt(service, record)?;
    if record.auth != <[u8; 32]>::from(Sha256::digest(original)) {
        return Err(lease::blocked());
    }
    let path = service.home.join("auth.json");
    let version = marker_version(&path)?.ok_or_else(lease::blocked)?;
    let raw = read_bytes(&path, false)?.ok_or_else(lease::blocked)?;
    let owner = parse_auth(original)?.owner();
    if parse_auth(&raw)?.owner() != owner || service.verify(&record.target)?.owner() != owner {
        return Err(lease::blocked());
    }
    let fp = grant_fingerprint(&raw)?;
    if marker_version(&path)? != Some(version)
        || read_bytes(&path, false)?.as_deref() != Some(raw.as_slice())
    {
        return Err(lease::blocked());
    }
    lease::verify_original(service, native, record, fence)?;
    verify_resume_receipt(service, record)?;
    check_switch_generation(service, record)?;
    if marker_version(&path)? != Some(version) {
        return Err(lease::blocked());
    }
    Ok(fp)
}
fn mark_readback_failure(
    service: &Service,
    native: &crate::native_lock::NativeLockSet,
    record: &super::resume_lease::Lease,
    fence: [u8; 32],
) {
    use super::resume_lease::{self as lease, Failure};
    // Do not write a failure into a replaced or foreign directory. The original
    // native/old-grant markers remain untouched even when evidence is missing.
    if lease::verify_original(service, native, record, fence).is_ok() {
        let mut failed = record.clone();
        failed.failure = Some(Failure::NativeReadbackUnknown);
        let _ = lease::save(service, &failed);
    }
}

#[cfg(test)]
fn has_new_turn(turn: &Turn) -> Result<bool, CoreError> {
    Ok(rollout_evidence(
        &turn.path,
        turn.offset,
        turn.prefix_digest,
        Some(rollout_object(&File::open(&turn.path)?)?),
        &turn.choice.turn_id,
    )?
    .is_some())
}
pub(super) fn inspect_running_turn(
    service: &Service,
    lease: &super::resume_lease::Lease,
) -> Option<String> {
    let (offset, digest) = lease.prefix?;
    let files = recent_files(&service.home).ok()?;
    if files.ambiguous.contains(&lease.thread.to_ascii_lowercase()) {
        return None;
    }
    let (_, path) = files
        .paths
        .into_iter()
        .find(|(id, _)| id == &lease.thread)?;
    rollout_evidence(&path, offset, digest, lease.rollout_object, &lease.turn)
        .ok()
        .flatten()
        .map(|v| v.0)
}
pub(super) fn rollout_object(file: &File) -> Result<[u8; 32], CoreError> {
    let mut h = Sha256::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = file.metadata()?;
        if !m.is_file() || m.nlink() != 1 || m.ino() == 0 {
            return Err(super::resume_lease::blocked());
        }
        h.update(m.dev().to_be_bytes());
        h.update(m.ino().to_be_bytes());
        h.update(m.uid().to_be_bytes());
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: retained readable file handle and initialized writable output.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if info.nNumberOfLinks != 1
            || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (info.nFileIndexHigh == 0 && info.nFileIndexLow == 0)
        {
            return Err(super::resume_lease::blocked());
        }
        for v in [
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
            info.ftCreationTime.dwHighDateTime,
            info.ftCreationTime.dwLowDateTime,
        ] {
            h.update(v.to_be_bytes());
        }
    }
    Ok(h.finalize().into())
}
fn rollout_evidence(
    path: &Path,
    offset: u64,
    prefix_digest: [u8; 32],
    object: Option<[u8; 32]>,
    previous: &str,
) -> Result<Option<(String, bool)>, CoreError> {
    use crate::native_lock::marker_version;
    check_file(path)?;
    let before = marker_version(path)?.ok_or_else(super::resume_lease::blocked)?;
    let mut file = File::open(path)?;
    if object != Some(rollout_object(&file)?) {
        return Ok(None);
    }
    let mut digest = Sha256::new();
    let mut prefix = (&mut file).take(offset);
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let n = prefix.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
    }
    let hash: [u8; 32] = digest.finalize().into();
    if prefix.limit() != 0 || hash != prefix_digest {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut raw = Vec::new();
    file.take(1024 * 1024 + 1).read_to_end(&mut raw)?;
    if raw.len() > 1024 * 1024 || marker_version(path)? != Some(before) {
        return Ok(None);
    }
    Ok(follow_up_evidence(&raw, previous))
}

// A start event alone may belong to another writer. Require a complete new
// turn-start record and the exact fixed follow-up text in the same append.
// Unsupported rollout schemas or incomplete records remain unconfirmed.
#[cfg(test)]
pub(super) fn confirmed_follow_up(raw: &[u8], previous: &str) -> bool {
    follow_up_evidence(raw, previous).is_some()
}
fn follow_up_evidence(raw: &[u8], previous: &str) -> Option<(String, bool)> {
    let mut native_success = false;
    let mut uncertain_or_failed = false;
    let mut started: Option<String> = None;
    let mut input_turn: Option<String> = None;
    let mut completed = false;
    for line in raw.split_inclusive(|b| *b == b'\n') {
        if !line.ends_with(b"\n") {
            break;
        }
        let Ok(row) = serde_json::from_slice::<Value>(line) else {
            return None;
        };
        if row["type"] != "event_msg" {
            continue;
        }
        let payload = &row["payload"];
        match payload["type"].as_str() {
            Some("task_started" | "turn_started") => {
                let id = payload["turn_id"]
                    .as_str()
                    .filter(|id| valid_turn(id) && *id != previous)?;
                if payload
                    .get("root_turn_id")
                    .is_some_and(|root| !root.is_null() && root != id)
                    || started.as_ref().is_some_and(|prior| prior != id)
                    || input_turn.as_ref().is_some_and(|input| input != id)
                    || completed
                {
                    return None;
                }
                started = Some(id.into());
            }
            Some("user_message") => {
                if payload["message"] != FOLLOW_UP || completed {
                    return None;
                }
                // Native user_message events may omit turn_id. Without the
                // ID, only an already-observed start can bind the input to a
                // specific new turn. Never infer that association backwards.
                let id = match payload.get("turn_id") {
                    Some(value) if !value.is_null() => value.as_str(),
                    _ => started.as_deref(),
                };
                let id = id.filter(|id| valid_turn(id) && *id != previous)?;
                if input_turn.as_ref().is_some_and(|prior| prior != id)
                    || started.as_ref().is_some_and(|prior| prior != id)
                {
                    return None;
                }
                input_turn = Some(id.into());
            }
            Some("turn_aborted" | "thread_rolled_back") => return None,
            Some("task_complete" | "turn_complete") => {
                let id = started.as_deref()?;
                if input_turn.as_deref() != Some(id)
                    || payload
                        .get("turn_id")
                        .is_some_and(|turn| !turn.is_null() && turn != id)
                {
                    return None;
                }
                if completed {
                    return None;
                }
                completed = true;
                // A correlated original provider completion is required, not an
                // arbitrary stdout/exit code, an unbound end, or merely new input.
                let status = payload.get("status");
                native_success = payload["turn_id"].as_str() == Some(id)
                    && (status.is_none()
                        || matches!(
                            status.and_then(Value::as_str),
                            Some("success" | "succeeded" | "completed")
                        ))
                    && payload.get("error").is_none_or(Value::is_null)
                    && payload.get("failure").is_none_or(Value::is_null);
            }
            Some("error" | "turn_failed" | "task_failed" | "stream_error") => {
                uncertain_or_failed = true
            }
            _ => {}
        }
    }
    // Read the entire complete append before accepting its evidence. A later
    // conflicting start or input/abort in the same sample defeats confirmation.
    let id = started?;
    (input_turn.as_deref() == Some(&id)).then_some((
        id,
        native_success && !uncertain_or_failed && raw.ends_with(b"\n"),
    ))
}

#[cfg(test)]
mod native_outcome_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn follow_up_visibility_does_not_clear_a_grant_without_correlated_positive_completion() {
        let run = |tail: Vec<Value>| {
            let base = [
                json!({"type":"task_started","turn_id":"next"}),
                json!({"type":"user_message","turn_id":"next","message":FOLLOW_UP}),
            ];
            let s = base
                .into_iter()
                .chain(tail)
                .map(|p| format!("{}\n", json!({"type":"event_msg","payload":p})))
                .collect::<String>();
            follow_up_evidence(s.as_bytes(), "old")
        };
        let completed = json!({"type":"task_complete","turn_id":"next","status":"completed"});
        assert_eq!(run(vec![]), Some(("next".into(), false)));
        assert_eq!(
            run(vec![json!({"type":"task_complete","turn_id":"next"})]),
            Some(("next".into(), true))
        );
        assert_eq!(
            run(vec![
                json!({"type":"task_complete","turn_id":"next","status":"failed"})
            ]),
            Some(("next".into(), false))
        );
        assert_eq!(
            run(vec![json!({"type":"error"}), completed.clone()]),
            Some(("next".into(), false))
        );
        assert_eq!(
            run(vec![
                json!({"type":"task_complete","turn_id":"unrelated","status":"completed"})
            ]),
            None
        );
        assert_eq!(run(vec![completed]), Some(("next".into(), true)));
    }
}
