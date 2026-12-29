//! A fleet is a static assignment, not leader election: one explicitly named local
//! scheduler is allowed to dispatch, enrolled peers never take over. No credentials,
//! clock comparisons, distributed locks or synchronization between machines.
use super::*;
use crate::{
    app::BatchResult,
    codex::quota::QuotaOptions,
    vault::{atomic_write, read_bytes},
};
use acct_protocol::{ErrorInfo, ExitCode, WarmupData, WarmupFleet, WarmupResult};
use chrono::{Datelike, Local, Timelike};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

pub(super) const STATE: &str = "warmup-fleet-v1.json";

pub(super) fn valid_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
pub(super) fn scheduler_id(runtime: &dyn ScheduleRuntime) -> Result<String, CoreError> {
    use sha2::{Digest, Sha256};
    let fingerprint = runtime.fleet_machine_id()?;
    if fingerprint.trim().is_empty() {
        return Err(CoreError::blocked("Cannot identify the scheduler host"));
    }
    let path = resolved_root(&runtime.lock_dir()?)?;
    let path = path
        .to_str()
        .ok_or_else(|| invalid("Invalid scheduler profile path"))?;
    Ok(format!(
        "{:x}",
        Sha256::digest(format!("warmup-fleet-v1\0{fingerprint}\0{path}"))
    )[..32]
        .to_string())
}
#[cfg(windows)]
pub(super) fn local_machine_id() -> Result<String, CoreError> {
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY,
    };
    let key: Vec<_> = r"SOFTWARE\Microsoft\Cryptography"
        .encode_utf16()
        .chain([0])
        .collect();
    let name: Vec<_> = "MachineGuid".encode_utf16().chain([0]).collect();
    let mut value = [0u16; 64];
    let mut size = std::mem::size_of_val(&value) as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            std::ptr::null_mut(),
            value.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if rc != 0 {
        return Err(CoreError::blocked(
            "Cannot identify local warmup scheduler installation",
        ));
    }
    let end = value.iter().position(|&v| v == 0).unwrap_or(value.len());
    normalized_machine_id(
        &String::from_utf16(&value[..end])
            .map_err(|_| invalid("Invalid scheduler installation ID"))?,
    )
}
#[cfg(not(windows))]
pub(super) fn local_machine_id() -> Result<String, CoreError> {
    normalized_machine_id(&std::fs::read_to_string("/etc/machine-id")?)
}
fn normalized_machine_id(raw: &str) -> Result<String, CoreError> {
    let id = raw.trim().replace('-', "").to_ascii_lowercase();
    if !valid_id(&id) || id.bytes().all(|b| b == b'0') {
        return Err(CoreError::blocked(
            "Missing or uninitialized OS installation identity",
        ));
    }
    Ok(id)
}
fn fresh_id() -> Result<String, CoreError> {
    let mut buf = [0u8; 16];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| CoreError::Internal("Cannot generate warmup scheduler ID".into()))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum TransitionKind {
    Enable,
    Disable,
}
impl TransitionKind {
    fn label(self) -> &'static str {
        match self {
            Self::Enable => "enable",
            Self::Disable => "disable",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PendingNativeTransition {
    id: String,
    kind: TransitionKind,
    data_dir: PathBuf,
    boot: [u8; 32],
}
impl PendingNativeTransition {
    fn new(
        paths: &Paths,
        runtime: &dyn ScheduleRuntime,
        kind: TransitionKind,
    ) -> Result<Self, CoreError> {
        let boot = runtime.native_boot_generation()?;
        if boot == [0; 32] {
            return Err(CoreError::blocked(
                "The original OS boot could not be confirmed",
            ));
        }
        Ok(Self {
            id: fresh_id()?,
            kind,
            data_dir: resolved_root(&paths.data_dir)?,
            boot,
        })
    }

    fn notice(&self, instance: &str) -> String {
        format!(
            "Unresolved native warmup transition {} ({}) on scheduler {}. Scheduled dispatch is blocked and remains revoked. Do not retry enable, disable or fleet changes. On the original device, review and remove only the LoginFerry warmup entry: Windows Task Scheduler AccountSwitcher-Warmup-Codex; Linux user acct-warmup-codex.timer/service, their pending jobs and the matching AccountSwitcher-Warmup-Codex crontab marker block. Restart the OS, then confirm the original entries are absent. Use the original --data-dir {} (if overridden) and run acct schedule warmup recovery-ack --expect-instance {} --transition-id {}. This clears only the reviewed marker, never re-arms the schedule.",
            self.id, self.kind.label(), instance, self.data_dir.display(), instance, self.id
        )
    }
}

pub(super) struct NativeTransition {
    pending: PendingNativeTransition,
    instance: String,
    pub(super) previous: Option<(Plan, PathBuf)>,
}
impl NativeTransition {
    pub(super) fn notice(&self) -> String {
        self.pending.notice(&self.instance)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    instance: String,
    authority: Option<String>,
    // Persist host-local state outside --data-dir so a different override
    // cannot turn a follower into an unmanaged primary. Never sync this file.
    active_dir: Option<PathBuf>,
    active: Option<Plan>,
    // Only serialize an unresolved transition. A pre-fence reader rejects this
    // field via deny_unknown_fields; ordinary historical records stay readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_native_transition: Option<PendingNativeTransition>,
    last_periodic: i64,
    last_interval_due: i64,
    last_calendar: i64,
}
impl State {
    fn receipt(&self) -> Option<WarmupFleet> {
        Some(WarmupFleet {
            instance: self.instance.clone(),
            authority: self.authority.clone()?,
        })
    }
    fn load(runtime: &dyn ScheduleRuntime) -> Result<Option<Self>, CoreError> {
        let file = resolved_root(&runtime.lock_dir()?)?.join(STATE);
        let Some(bytes) = read_bytes(&file, true)? else {
            return Ok(None);
        };
        if bytes.len() > 256 * 1024 {
            return Err(invalid("Oversized warmup fleet record"));
        }
        let s: Self = serde_json::from_slice(&bytes)
            .map_err(|_| invalid("Invalid warmup fleet record; no warmup dispatched"))?;
        if !valid_id(&s.instance)
            || s.instance != scheduler_id(runtime)?
            || s.authority.as_deref().is_some_and(|id| !valid_id(id))
            || s.last_periodic < 0
            || s.last_interval_due < 0
            || s.last_calendar < 0
            || s.pending_native_transition.as_ref().is_some_and(|pending| {
                !valid_id(&pending.id)
                    || !pending.data_dir.is_absolute()
                    || pending.boot == [0; 32]
                    || s.active.is_some()
            })
            || s.active.as_ref().is_some_and(|p| {
                s.authority.as_ref().is_some_and(|id| id != &s.instance)
                    || s.active_dir.is_none()
                    || p.fleet_tick.as_deref().is_none_or(|t| !valid_id(t))
                    || p.bindings
                        .as_ref()
                        .is_some_and(|b| !valid_bindings(&p.targets, b))
                    || match &p.schedule {
                        Schedule::Interval(mins) => validate_interval(*mins).is_err(),
                        Schedule::Cron(c) => CronSpec::parse(&c.text).as_ref().ok() != Some(c),
                    }
            })
        {
            return Err(invalid(
                "Invalid warmup fleet state; repair the local scheduler configuration",
            ));
        }
        Ok(Some(s))
    }
    fn require_clear(&self) -> Result<(), CoreError> {
        if let Some(pending) = &self.pending_native_transition {
            return Err(CoreError::RecoveryRequired(pending.notice(&self.instance)));
        }
        Ok(())
    }

    fn save(&self, runtime: &dyn ScheduleRuntime) -> Result<(), CoreError> {
        let bytes = serde_json::to_vec(self)
            .map_err(|_| CoreError::Internal("Cannot encode warmup fleet".into()))?;
        if bytes.len() > 256 * 1024 {
            return Err(invalid("Oversized warmup fleet configuration"));
        }
        atomic_write(&resolved_root(&runtime.lock_dir()?)?.join(STATE), &bytes)
    }
}
pub(super) fn require_clear(runtime: &dyn ScheduleRuntime) -> Result<(), CoreError> {
    if let Some(state) = State::load(runtime)? {
        state.require_clear()?;
    }
    Ok(())
}
pub(super) fn pending_notice(runtime: &dyn ScheduleRuntime) -> Result<Option<String>, CoreError> {
    Ok(State::load(runtime)?.and_then(|s| {
        s.pending_native_transition
            .as_ref()
            .map(|pending| pending.notice(&s.instance))
    }))
}
pub(super) fn status(runtime: &dyn ScheduleRuntime) -> Result<Option<WarmupFleet>, CoreError> {
    Ok(State::load(runtime)?.and_then(|s| s.receipt()))
}
pub(super) fn reconcile_status(
    paths: &Paths,
    runtime: &dyn ScheduleRuntime,
    actual: &mut ScheduleWarmupData,
) -> Result<(), CoreError> {
    let state = State::load(runtime)?;
    actual.fleet = state.as_ref().and_then(State::receipt);
    if let Some(notice) = state.as_ref().and_then(|s| {
        s.pending_native_transition
            .as_ref()
            .map(|pending| pending.notice(&s.instance))
    }) {
        append_warning(actual, &notice);
        return Ok(());
    }
    if !actual.enabled {
        return Ok(());
    }
    // Installed legacy tasks remain visible and removable. No identity is
    // inferred from today's aliases, even on an unenrolled standalone host.
    let Some(plan) = state.as_ref().and_then(|s| s.active.as_ref()) else {
        append_warning(actual, REENABLE_BINDINGS);
        return Ok(());
    };
    if plan.confirmed_bindings().is_err() {
        append_warning(actual, REENABLE_BINDINGS);
        return Ok(());
    }
    let confirmed = (|| -> Result<bool, CoreError> {
        let s = state.as_ref().unwrap();
        Ok(s.authority.as_ref().is_none_or(|id| id == &s.instance)
            && s.active_dir.as_ref() == Some(&resolved_root(&paths.data_dir)?)
            && cadence_matches(&plan.schedule, actual)
            && reset::matches_native_command(
                paths,
                actual,
                plan,
                runtime.platform(),
                &reset::expected_task_executable(runtime)?,
            )?)
    })()
    .unwrap_or(false);
    if confirmed {
        describe_bindings(actual, plan);
    } else {
        append_warning(actual,"The native warmup task is installed but dispatch is blocked: fleet authority, plan ID, command or cadence differs. Remove the stale task; re-enable on the designated primary or standalone host.");
    }
    Ok(())
}
fn native(runtime: &dyn ScheduleRuntime) -> Result<ScheduleWarmupData, CoreError> {
    match runtime.platform() {
        SchedulePlatform::Windows => windows_status(runtime),
        SchedulePlatform::Linux => linux_status(runtime),
    }
}
pub fn configure_warmup_fleet(
    paths: &Paths,
    role: &str,
    expected_instance: &str,
    expected_authority: Option<&str>,
) -> Result<ScheduleWarmupData, CoreError> {
    configure_checked(
        paths,
        role,
        expected_instance,
        expected_authority,
        &RealRuntime,
    )
}
#[cfg(test)]
pub(super) fn configure(
    paths: &Paths,
    role: &str,
    runtime: &dyn ScheduleRuntime,
) -> Result<ScheduleWarmupData, CoreError> {
    configure_checked(
        paths,
        role,
        &scheduler_id(runtime)?,
        status(runtime)?.as_ref().map(|s| s.authority.as_str()),
        runtime,
    )
}
pub(super) fn configure_checked(
    paths: &Paths,
    role: &str,
    expected_instance: &str,
    expected_authority: Option<&str>,
    runtime: &dyn ScheduleRuntime,
) -> Result<ScheduleWarmupData, CoreError> {
    if role != "primary" && role != "leave" && !valid_id(role) {
        return Err(invalid(
            "Specify primary, leave or the primary scheduler's 32-character ID",
        ));
    }
    let _lock = schedule_lock(runtime)?;
    let instance = scheduler_id(runtime)?;
    if expected_instance != instance || expected_authority.is_some_and(|id| !valid_id(id)) {
        return Err(CoreError::blocked(
            "Warmup scheduler identity changed; read the device again",
        ));
    }
    let existing = State::load(runtime)?;
    if let Some(state) = &existing {
        state.require_clear()?;
    }
    if existing.as_ref().and_then(|s| s.authority.as_deref()) != expected_authority {
        return Err(CoreError::blocked(
            "Warmup authority changed; read the device again",
        ));
    }
    let mut current = native(runtime)?;
    current.scheduler_id = Some(instance.clone());
    // A disabled-but-installed task can be started manually, unlike a removed task.
    if current.enabled || current.command.is_some() {
        return Err(CoreError::blocked("Remove the installed warmup schedule and let any old run finish before changing fleet membership"));
    }
    let mut s = match existing {
        Some(s) => s,
        None if role == "leave" => return Ok(current),
        None => State {
            instance,
            authority: None,
            active_dir: None,
            active: None,
            pending_native_transition: None,
            last_periodic: 0,
            last_interval_due: 0,
            last_calendar: 0,
        },
    };
    let authority = match role {
        "leave" => None,
        "primary" => Some(s.instance.clone()),
        id if id == s.instance => {
            return Err(invalid(
                "The primary ID equals this installation. Check the selected device and cloned OS identities; do not create a second primary.",
            ))
        }
        id => Some(id.to_owned()),
    };
    if s.authority.is_some() && authority.is_some() && s.authority != authority {
        return Err(CoreError::blocked(
            "Leave the current group explicitly before changing its authority",
        ));
    }
    s.authority = authority;
    s.active = None;
    if s.authority.as_ref() == Some(&s.instance) {
        let dir = resolved_root(&paths.data_dir)?;
        if s.active_dir.as_ref().is_some_and(|d| d != &dir) {
            return Err(CoreError::blocked(
                "The scheduling data directory changed; retain the original warmup ledger",
            ));
        }
        s.active_dir = Some(dir);
    }
    s.save(runtime)?;
    current.fleet = status(runtime)?;
    Ok(current)
}
fn transition_state(runtime: &dyn ScheduleRuntime) -> Result<State, CoreError> {
    let s = match State::load(runtime)? {
        Some(state) => state,
        None => State {
            instance: scheduler_id(runtime)?,
            authority: None,
            active_dir: None,
            active: None,
            pending_native_transition: None,
            last_periodic: 0,
            last_interval_due: 0,
            last_calendar: 0,
        },
    };
    s.require_clear()?;
    Ok(s)
}

fn stage(
    runtime: &dyn ScheduleRuntime,
    s: &mut State,
    pending: PendingNativeTransition,
    target_dir: Option<PathBuf>,
) -> Result<NativeTransition, CoreError> {
    s.require_clear()?;
    let previous = s.active.take().zip(s.active_dir.clone());
    let transition = NativeTransition {
        pending: pending.clone(),
        instance: s.instance.clone(),
        previous,
    };
    if let Some(dir) = target_dir {
        s.active_dir = Some(dir);
    }
    s.pending_native_transition = Some(pending);
    // One atomic publication revokes dispatch and fences every future reader.
    s.save(runtime)?;
    Ok(transition)
}
pub(super) fn stage_plan(
    paths: &Paths,
    runtime: &dyn ScheduleRuntime,
    plan: &mut Plan,
) -> Result<NativeTransition, CoreError> {
    plan.confirmed_bindings()?;
    let mut s = transition_state(runtime)?;
    if s.authority.as_ref().is_some_and(|id| id != &s.instance) {
        return Err(CoreError::blocked(
            "Only the designated fleet primary can install scheduled warmups",
        ));
    }
    let pending = PendingNativeTransition::new(paths, runtime, TransitionKind::Enable)?;
    let dir = pending.data_dir.clone();
    if s.authority.is_some() && s.active_dir.as_ref() != Some(&dir) {
        return Err(CoreError::blocked(
            "Use the original primary scheduler data directory",
        ));
    }
    plan.fleet_tick = Some(fresh_id()?);
    stage(runtime, &mut s, pending, Some(dir))
}
pub(super) fn stage_disable(
    paths: &Paths,
    runtime: &dyn ScheduleRuntime,
) -> Result<NativeTransition, CoreError> {
    let mut s = transition_state(runtime)?;
    let pending = PendingNativeTransition::new(paths, runtime, TransitionKind::Disable)?;
    stage(runtime, &mut s, pending, None)
}
fn exact_transition(
    runtime: &dyn ScheduleRuntime,
    instance: &str,
    pending: &PendingNativeTransition,
) -> Result<State, CoreError> {
    let s = State::load(runtime)?.ok_or_else(|| {
        CoreError::RecoveryRequired("The original scheduler transition record is missing".into())
    })?;
    if s.instance != instance
        || s.pending_native_transition.as_ref() != Some(pending)
        || s.active.is_some()
    {
        return Err(CoreError::RecoveryRequired("The original scheduler transition changed; preserve it and inspect the local scheduler".into()));
    }
    Ok(s)
}

/// Complete only this in-memory, still-locked transition. Automatic failure
/// cleanup may clear the marker but never re-arms the old dispatch plan.
pub(super) fn finish_transition(
    runtime: &dyn ScheduleRuntime,
    transition: &NativeTransition,
    activate: Option<&Plan>,
) -> Result<Option<WarmupFleet>, CoreError> {
    let mut s = exact_transition(runtime, &transition.instance, &transition.pending)?;
    if let Some(plan) = activate {
        if transition.pending.kind != TransitionKind::Enable || plan.fleet_tick.is_none() {
            return Err(CoreError::RecoveryRequired(
                "The completed scheduler transition does not match the selected plan".into(),
            ));
        }
        s.active = Some(plan.clone());
    }
    s.pending_native_transition = None;
    if let Err(error) = s.save(runtime) {
        // Atomic replacement can report a final durability failure after
        // publishing. Never claim an unconfirmed new active plan. Revoke
        // only if readback proves that exact attempted publication.
        if let Some(plan) = activate {
            let safe = (|| -> Result<bool, CoreError> {
                let Some(mut observed) = State::load(runtime)? else {
                    return Ok(false);
                };
                if observed.instance != transition.instance {
                    return Ok(false);
                }
                if observed.pending_native_transition.as_ref() == Some(&transition.pending)
                    && observed.active.is_none()
                {
                    return Ok(true);
                }
                if observed.pending_native_transition.is_none()
                    && observed.active.as_ref() == Some(plan)
                {
                    observed.active = None;
                    observed.pending_native_transition = Some(transition.pending.clone());
                    observed.save(runtime)?;
                    return Ok(true);
                }
                Ok(false)
            })()
            .unwrap_or(false);
            return Err(CoreError::RecoveryRequired(format!(
                "Could not confirm final scheduler activation ({error}); {}. {}",
                if safe {
                    "dispatch was revoked"
                } else {
                    "dispatch revocation is not confirmed"
                },
                transition.notice()
            )));
        }
        return Err(CoreError::RecoveryRequired(format!(
            "Could not confirm closing the original scheduler transition ({error}). {}",
            transition.notice()
        )));
    }
    Ok(s.receipt())
}

pub(super) fn pending_for_ack(
    paths: &Paths,
    runtime: &dyn ScheduleRuntime,
    expect_instance: &str,
    transition_id: &str,
) -> Result<PendingNativeTransition, CoreError> {
    if !valid_id(expect_instance) || !valid_id(transition_id) {
        return Err(invalid("Invalid scheduler instance or transition ID"));
    }
    let state = State::load(runtime)?
        .ok_or_else(|| CoreError::blocked("No unresolved scheduler transition was found"))?;
    let pending = state
        .pending_native_transition
        .ok_or_else(|| CoreError::blocked("No unresolved scheduler transition was found"))?;
    let notice = || pending.notice(&state.instance);
    if state.instance != expect_instance {
        return Err(CoreError::RecoveryRequired(format!(
            "The expected scheduler instance does not match. {}",
            notice()
        )));
    }
    if pending.id != transition_id {
        return Err(CoreError::RecoveryRequired(format!(
            "The reviewed transition ID does not match. {}",
            notice()
        )));
    }
    if pending.data_dir != resolved_root(&paths.data_dir)? {
        return Err(CoreError::RecoveryRequired(format!(
            "Recovery requires the original scheduler data directory. {}",
            notice()
        )));
    }
    let observed_boot = runtime.native_boot_generation().map_err(|error| {
        CoreError::RecoveryRequired(format!(
            "The new OS boot could not be confirmed ({error}). {}",
            notice()
        ))
    })?;
    if observed_boot == [0; 32] || observed_boot == pending.boot {
        return Err(CoreError::RecoveryRequired(format!("The original OS boot has not changed; restart the original device after reviewing the task. {}", notice())));
    }
    Ok(pending)
}

pub(super) fn acknowledge(
    runtime: &dyn ScheduleRuntime,
    expect_instance: &str,
    pending: &PendingNativeTransition,
) -> Result<Option<WarmupFleet>, CoreError> {
    let mut s = exact_transition(runtime, expect_instance, pending)?;
    s.pending_native_transition = None;
    // The original fleet/reset dispatch stays disarmed even after the
    // operator verifies the task absence on a new OS boot.
    s.active = None;
    s.save(runtime)?;
    Ok(s.receipt())
}

fn admitted(
    paths: &Paths,
    runtime: &dyn ScheduleRuntime,
    ticket: Option<&str>,
) -> Result<Option<State>, CoreError> {
    let Some(ticket) = ticket else {
        return Err(CoreError::blocked(REENABLE_BINDINGS));
    };
    let s = State::load(runtime)?.ok_or_else(|| CoreError::blocked(REENABLE_BINDINGS))?;
    s.require_clear()?;
    if s.authority.as_ref().is_some_and(|id| id != &s.instance)
        || s.active.as_ref().and_then(|p| p.fleet_tick.as_deref()) != Some(ticket)
        || s.active_dir.as_ref() != Some(&resolved_root(&paths.data_dir)?)
    {
        return Err(CoreError::blocked("Unmarked, stale or non-primary scheduled warmup blocked; for a deliberate manual request use --manual"));
    }
    s.active.as_ref().unwrap().confirmed_bindings()?;
    Ok(Some(s))
}
pub(super) fn bound_plan(
    paths: &Paths,
    runtime: &dyn ScheduleRuntime,
    ticket: Option<&str>,
) -> Result<Plan, CoreError> {
    Ok(admitted(paths, runtime, ticket)?.unwrap().active.unwrap())
}
#[cfg(test)]
pub(super) fn gate(
    paths: &Paths,
    runtime: &dyn ScheduleRuntime,
    ticket: Option<&str>,
) -> Result<(), CoreError> {
    admitted(paths, runtime, ticket).map(|_| ())
}
fn no_work(reason: &str) -> BatchResult<WarmupData> {
    (
        WarmupData { results: vec![] },
        ExitCode::Success,
        vec![reason.into()],
        None,
    )
}

fn cron_field_matches(field: &str, value: u32, bounds: (u32, u32), dow: bool) -> bool {
    field.split(',').any(|item| {
        let (base, step) = item.split_once('/').unwrap_or((item, "1"));
        let (start, end) = if base == "*" {
            bounds
        } else if let Some((a, b)) = base.split_once('-') {
            (a.parse().unwrap_or(u32::MAX), b.parse().unwrap_or(0))
        } else {
            let n = base.parse().unwrap_or(u32::MAX);
            (n, if item.contains('/') { bounds.1 } else { n })
        };
        let hit =
            |v| (start..=end).contains(&v) && (v - start) % step.parse::<u32>().unwrap_or(1) == 0;
        hit(value) || (dow && value == 0 && hit(7))
    })
}
fn cron_due(c: &CronSpec, now: chrono::DateTime<Local>) -> bool {
    let values = [
        now.minute(),
        now.hour(),
        now.day(),
        now.month(),
        now.weekday().num_days_from_sunday(),
    ];
    let hit = |i: usize| cron_field_matches(&c.fields[i], values[i], CRON_RANGES[i], i == 4);
    hit(0)
        && hit(1)
        && hit(3)
        && if c.fields[2].starts_with('*') || c.fields[4].starts_with('*') {
            hit(2) && hit(4)
        } else {
            hit(2) || hit(4)
        }
}
fn claim_cadence(s: &mut State, now: chrono::DateTime<Local>) -> bool {
    let secs = now.timestamp();
    // One wall clock only. A backward clock jump must not reopen a claimed
    // interval or repeated civil minute (including daylight-saving fallback).
    if secs <= s.last_periodic {
        return false;
    }
    let civil = now
        .format("%Y%m%d%H%M")
        .to_string()
        .parse::<i64>()
        .unwrap_or(0);
    match &s.active.as_ref().unwrap().schedule {
        Schedule::Interval(n) => {
            let period = i64::from(*n) * 60;
            let base = if s.last_interval_due != 0 {
                s.last_interval_due
            } else {
                s.last_periodic
            };
            if base == 0 {
                s.last_interval_due = secs
            } else {
                // Preserve the original logical cadence despite a few seconds of OS launch variance.
                let cycles = secs.saturating_sub(base).saturating_add(10) / period;
                if cycles < 1 {
                    return false;
                }
                s.last_interval_due = base.saturating_add(cycles.saturating_mul(period));
            }
        }
        Schedule::Cron(c) if civil <= s.last_calendar || !cron_due(c, now) => return false,
        Schedule::Cron(_) => {
            s.last_interval_due = 0;
        }
    }
    s.last_periodic = secs;
    s.last_calendar = s.last_calendar.max(civil);
    true
}
fn same_cron(a: &CronSpec, b: &CronSpec) -> bool {
    let day_or = |c: &CronSpec| !c.fields[2].starts_with('*') && !c.fields[4].starts_with('*');
    day_or(a) == day_or(b)
        && CRON_RANGES.iter().enumerate().all(|(i, &range)| {
            (range.0..=if i == 4 { 6 } else { range.1 }).all(|v| {
                cron_field_matches(&a.fields[i], v, range, i == 4)
                    == cron_field_matches(&b.fields[i], v, range, i == 4)
            })
        })
}
pub(super) fn cadence_matches(schedule: &Schedule, status: &ScheduleWarmupData) -> bool {
    let read = status.cron.as_deref().and_then(|s| CronSpec::parse(s).ok());
    match (schedule, status.interval_mins, read) {
        (Schedule::Interval(want), Some(actual), None) => *want == actual && status.cron.is_none(),
        (Schedule::Interval(want), None, Some(actual)) => {
            interval_cron(*want)
                .and_then(|s| CronSpec::parse(&s).ok())
                .is_some_and(|expect| same_cron(&expect, &actual))
                || (*want == 1440
                    && status.backend == Some(ScheduleBackend::Schtasks)
                    && matches!(actual.shape(), Some(CronShape::Daily { .. })))
        }
        (Schedule::Cron(want), None, Some(actual)) => same_cron(want, &actual),
        _ => false,
    }
}
fn periodic_plan<'a>(
    s: &'a State,
    paths: &Paths,
    runtime: &dyn ScheduleRuntime,
    aliases: &[String],
    all: bool,
    jitter: u32,
) -> Result<&'a Plan, CoreError> {
    let p = s
        .active
        .as_ref()
        .ok_or_else(|| CoreError::blocked("Scheduled warmup is not armed"))?;
    let status = native(runtime)?;
    let selected = match &p.targets {
        Targets::All => all && aliases.is_empty(),
        Targets::Accounts(names) => !all && names == aliases,
    };
    if p.after_reset
        || !selected
        || p.jitter_mins != jitter
        || !status.enabled
        || !cadence_matches(&p.schedule, &status)
        || !reset::matches_native_command(
            paths,
            &status,
            p,
            runtime.platform(),
            &reset::expected_task_executable(runtime)?,
        )?
    {
        return Err(CoreError::blocked(
            "Fleet timer does not match the installed warmup plan",
        ));
    }
    Ok(p)
}
pub(super) fn reserve_periodic(
    paths: &Paths,
    runtime: &dyn ScheduleRuntime,
    aliases: &[String],
    all: bool,
    jitter: u32,
    ticket: &str,
    now: chrono::DateTime<Local>,
) -> Result<Option<i64>, CoreError> {
    let _lock = schedule_lock(runtime)?;
    let mut state = admitted(paths, runtime, Some(ticket))?.unwrap();
    periodic_plan(&state, paths, runtime, aliases, all, jitter)?;
    if !claim_cadence(&mut state, now) {
        return Ok(None);
    }
    state.save(runtime)?; // whole occurrence consumed before sleep or any provider request
    Ok(Some(state.last_periodic))
}
pub struct WarmupInvocation<'a> {
    pub aliases: &'a [String],
    pub all: bool,
    pub jitter: u32,
    pub timeout: u64,
    pub after_reset: bool,
    pub ticket: Option<&'a str>,
    pub manual: bool,
}
pub fn run_warmup(
    paths: &Paths,
    invocation: WarmupInvocation<'_>,
) -> Result<BatchResult<WarmupData>, CoreError> {
    let WarmupInvocation {
        aliases,
        all,
        jitter,
        timeout,
        after_reset,
        ticket,
        manual,
    } = invocation;
    let runtime = RealRuntime;
    if manual {
        if ticket.is_some() || jitter != 0 || after_reset {
            return Err(invalid("Manual warmup cannot contain scheduler options"));
        }
        return crate::app::warmup(paths, aliases, all, timeout);
    }
    let Some(ticket) = ticket else {
        // Legacy native commands and old unmarked manual invocations cannot
        // be distinguished. Only explicit --manual bypasses the installed plan.
        return Err(CoreError::blocked(REENABLE_BINDINGS));
    };
    if after_reset {
        return reset::run_reset_tick(paths, aliases, all, jitter, timeout, Some(ticket));
    }
    let Some(instant) =
        reserve_periodic(paths, &runtime, aliases, all, jitter, ticket, Local::now())?
    else {
        return Ok(no_work(
            "This interval or cron occurrence was already claimed or is not due",
        ));
    };
    if jitter > 0 {
        std::thread::sleep(Duration::from_secs(
            reset::random_delay(i64::from(jitter) * 60)? as u64,
        ));
    }
    let _lock = schedule_lock(&runtime)?;
    let state = admitted(paths, &runtime, Some(ticket))?.unwrap();
    let plan = periodic_plan(&state, paths, &runtime, aliases, all, jitter)?;
    if state.last_periodic != instant {
        return Ok(no_work("A newer occurrence superseded this delayed warmup"));
    }
    let headless = Headless::from_paths(paths)?;
    let options = QuotaOptions {
        timeout_secs: timeout,
        ..Default::default()
    };
    Ok(dispatch_batch(
        plan.confirmed_bindings()?,
        |alias, admit| {
            headless.warmup_reset_checked(alias, &options, |owner, home, _slot| admit(owner, home))
        },
    ))
}
type Admit<'a> = dyn FnMut(&str, &str) -> Result<bool, CoreError> + 'a;
pub(super) fn dispatch_batch(
    bindings: &[BoundSlot],
    mut run: impl FnMut(&str, &mut Admit<'_>) -> Result<Option<WarmupResult>, CoreError>,
) -> BatchResult<WarmupData> {
    let mut owners = BTreeSet::new();
    let mut results = vec![];
    let mut warnings = vec![];
    for binding in bindings {
        let alias = &binding.alias;
        let result = if binding.owner.is_none() {
            Err(CoreError::blocked(
                "Scheduled slot had no confirmed login at enable; re-enable to authorize it",
            ))
        } else {
            run(alias, &mut |owner, home| {
                // The callback is executed under the actual selected slot
                // lock by Headless::warmup_reset_checked. No wrong owner is
                // inserted into the dedup set or dispatched after alias reuse.
                if !binding.matches(alias, owner, home) {
                    return Err(CoreError::blocked("Scheduled slot identity or home changed; re-enable with the intended account"));
                }
                Ok(owners.insert(owner.to_owned()))
            })
        };
        match result {
            Ok(Some(row)) => results.push(row),
            Ok(None) => warnings.push(format!(
                "{alias}: skipped another alias for the same account/workspace"
            )),
            Err(e) => results.push(WarmupResult {
                alias: alias.clone(),
                windows: Default::default(),
                error: Some(e.error_info()),
            }),
        }
    }
    let failures = results.iter().filter(|r| r.error.is_some()).count();
    let code = if failures == 0 {
        ExitCode::Success
    } else if failures < results.len() {
        ExitCode::PartialFailure
    } else {
        ExitCode::GeneralError
    };
    let error = (failures > 0).then(|| ErrorInfo {
        code: if code == ExitCode::PartialFailure {
            acct_protocol::error_codes::PARTIAL_FAILURE
        } else {
            "COMMAND_FAILED"
        }
        .into(),
        message: "Scheduled warmup incomplete; this occurrence will not be retried".into(),
        details: None,
    });
    (WarmupData { results }, code, warnings, error)
}
