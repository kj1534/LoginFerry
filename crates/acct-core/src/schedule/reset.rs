//! Reset-triggered warmup consumes a previously observed window once.
//! An explicitly armed timer passively samples a bounded number of owners using
//! usage GETs. Never infer a reset from cache, refresh a grant or replay an uncertain request.
use super::*;
use crate::{
    app::BatchResult,
    codex::{
        headless::same_alias,
        quota::{self, QuotaOptions},
    },
    vault::{atomic_write, read_bytes},
};
use acct_protocol::{
    AccountScope, CodexQuotaEntry, CodexQuotaSource, ErrorInfo, ExitCode, QuotaWindow, WarmupData,
    WarmupResult,
};
use chrono::{DateTime, Utc};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const FILE: &str = "codex-reset-warmup-v1.json";
const LOCK: &str = "codex-reset-warmup.lock";
const MAX_BYTES: usize = 1024 * 1024;
const MAX_OWNERS: usize = 256;
const MAX_BATCH: usize = 4;
const MAX_AGE_SECS: i64 = 5 * 60;
const MAX_WINDOW_SECS: i64 = 5 * 60 * 60 + 60;
const LATE_SECS: i64 = 10 * 60;
// Providers may supply reset_after_seconds instead of absolute epoch; coalesce small clock drift.
const RESET_DRIFT_SECS: i64 = 60;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Mode {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fleet_tick: Option<String>,
    all: bool,
    accounts: Vec<String>,
    jitter_mins: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bindings: Option<Vec<BoundSlot>>,
}
impl Mode {
    fn from_plan(plan: &Plan) -> Self {
        let (all, accounts) = match &plan.targets {
            Targets::All => (true, vec![]),
            Targets::Accounts(accounts) => (false, accounts.clone()),
        };
        Self {
            fleet_tick: plan.fleet_tick.clone(),
            all,
            accounts,
            jitter_mins: plan.jitter_mins,
            bindings: plan.bindings.clone(),
        }
    }
    fn valid(&self) -> bool {
        self.fleet_tick
            .as_ref()
            .is_none_or(|id| fleet::valid_id(id))
            && self.jitter_mins <= MAX_RESET_DELAY_MINS
            && (self.all == self.accounts.is_empty())
            && self.accounts.iter().all(|a| validate_alias(a).is_ok())
            && self.accounts.len() <= MAX_OWNERS
            && self.bindings.as_ref().is_none_or(|bindings| {
                valid_bindings(
                    &if self.all {
                        Targets::All
                    } else {
                        Targets::Accounts(self.accounts.clone())
                    },
                    bindings,
                )
            })
    }
    fn selects(&self, alias: &str) -> bool {
        self.all || self.accounts.iter().any(|a| same_alias(a, alias))
    }
    fn bound_matches_digest(&self, alias: &str, owner: &str, home: &str) -> bool {
        self.bindings.as_ref().is_some_and(|slots| {
            slots
                .iter()
                .any(|slot| slot.matches_digest(alias, owner, home))
        })
    }
    fn bound_matches(&self, alias: &str, owner: &str, home: &str) -> bool {
        self.bound_matches_digest(alias, owner, &digest(home))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    alias: String,
    home: String,
    observed_at: i64,
    reset_at: i64,
    due_at: i64,
}
impl Event {
    fn valid(&self, mode: &Mode) -> bool {
        validate_alias(&self.alias).is_ok()
            && mode.selects(&self.alias)
            && digest_shape(&self.home)
            && self.observed_at > 0
            && self.reset_at > self.observed_at
            && self.reset_at.saturating_sub(self.observed_at) <= MAX_WINDOW_SECS
            && self.due_at >= self.reset_at
            && self.due_at.saturating_sub(self.reset_at) <= i64::from(mode.jitter_mins) * 60
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Owner {
    last_observed: i64,
    consumed_through: i64,
    pending: Option<Event>,
}
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    /// Pre-existing passive ledgers do not opt into background HTTP reads on upgrade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    probe: Option<Probe>,
    mode: Option<Mode>,
    owners: BTreeMap<String, Owner>,
}
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    last_tick: i64,
    cursor: String,
    blocked: BTreeSet<String>,
}
fn time(raw: Option<&str>) -> Option<i64> {
    DateTime::parse_from_rfc3339(raw?)
        .ok()
        .map(|v| v.timestamp())
}
fn valid_pct(w: &QuotaWindow) -> bool {
    w.remaining_pct.is_finite() && (0.0..=100.0).contains(&w.remaining_pct)
}
fn load(root: &Path) -> Result<Option<Ledger>, CoreError> {
    let Some(bytes) = read_bytes(&root.join(FILE), true)? else {
        return Ok(None);
    };
    if bytes.len() > MAX_BYTES {
        return Err(invalid("Reset warmup ledger exceeds its size limit"));
    }
    let ledger: Ledger =
        serde_json::from_slice(&bytes).map_err(|_| invalid("Reset warmup ledger is malformed"))?;
    if ledger.probe.as_ref().is_some_and(|p| {
        p.last_tick < 0
            || !p.cursor.is_empty() && !digest_shape(&p.cursor)
            || p.blocked.len() > MAX_OWNERS
            || p.blocked.iter().any(|id| !digest_shape(id))
    }) || ledger.owners.len() > MAX_OWNERS
        || ledger.mode.as_ref().is_some_and(|m| !m.valid())
        || ledger.owners.iter().any(|(key, owner)| {
            !digest_shape(key)
                || owner.last_observed < 0
                || owner.consumed_through < 0
                || owner.pending.as_ref().is_some_and(|event| {
                    ledger.mode.as_ref().is_none_or(|m| {
                        !event.valid(m)
                            || (m.bindings.is_some()
                                && !m.bound_matches_digest(&event.alias, key, &event.home))
                    }) || owner.consumed_through >= event.reset_at
                        || owner.last_observed < event.observed_at
                })
        })
    {
        return Err(invalid("Reset warmup ledger is invalid"));
    }
    Ok(Some(ledger))
}
fn save(root: &Path, ledger: &Ledger) -> Result<(), CoreError> {
    let bytes = serde_json::to_vec(ledger)
        .map_err(|_| CoreError::Internal("Cannot encode reset warmup ledger".into()))?;
    if bytes.len() > MAX_BYTES {
        return Err(invalid("Reset warmup ledger exceeds its size limit"));
    }
    atomic_write(&root.join(FILE), &bytes)
}
/// Stage a disabled ledger before altering the native scheduler. Holding this
/// lock across the OS transition also excludes concurrent quota-observation writes.
/// A crash before activation therefore leaves no armed reset events.
pub(super) struct Transition {
    root: PathBuf,
    _lock: OperationLock,
    previous: Ledger,
    staged: Ledger,
    desired: Option<Mode>,
}
pub(super) fn prepare_transition(
    paths: &Paths,
    plan: Option<&Plan>,
) -> Result<Option<Transition>, CoreError> {
    let root = resolved_root(&paths.data_dir)?;
    let desired = plan.filter(|p| p.after_reset).map(Mode::from_plan);
    if desired.as_ref().is_some_and(|m| !m.valid()) {
        return Err(invalid("Invalid reset warmup configuration"));
    }
    if desired.is_none() && load(&root)?.is_none() {
        return Ok(None);
    }
    let lock = OperationLock::at(&root, LOCK)?;
    let previous = load(&root)?.unwrap_or_default();
    let mut staged = previous.clone();
    staged.mode = None;
    for owner in staged.owners.values_mut() {
        owner.pending = None;
    }
    save(&root, &staged)?; // validate and durably disarm before the first OS mutation
    Ok(Some(Transition {
        root,
        _lock: lock,
        previous,
        staged,
        desired,
    }))
}
impl Transition {
    pub(super) fn activate(&self) -> Result<(), CoreError> {
        let Some(mode) = &self.desired else {
            return Ok(());
        };
        // Keep the same-mode events on a successful replacement; otherwise only the
        // durable consumed watermark survives the explicit configuration change.
        let mut next = if self.previous.mode.as_ref() == Some(mode) {
            self.previous.clone()
        } else {
            self.staged.clone()
        };
        next.mode = Some(mode.clone());
        next.probe
            .get_or_insert_with(Probe::default)
            .blocked
            .clear();
        save(&self.root, &next)
    }
    pub(super) fn disarm(&self) -> Result<(), CoreError> {
        save(&self.root, &self.staged)
    }
    /// Restore old reset events only after independently checking that the
    /// original native schedule is still installed, including its full command.
    pub(super) fn restore_if_unchanged(
        &self,
        paths: &Paths,
        runtime: &dyn ScheduleRuntime,
    ) -> Result<bool, CoreError> {
        let Some(mode) = &self.previous.mode else {
            return Ok(true);
        };
        let status = match runtime.platform() {
            SchedulePlatform::Windows => windows_status(runtime)?,
            SchedulePlatform::Linux => linux_status(runtime)?,
        };
        let executable = expected_task_executable(runtime)?;
        if !status_matches(paths, &status, mode, runtime.platform(), &executable)? {
            return Ok(false);
        }
        save(&self.root, &self.previous)?;
        Ok(true)
    }
}
/// Readback must distinguish an installed native task from an armed ledger.
pub(super) fn reconcile_status(
    paths: &Paths,
    status: &mut ScheduleWarmupData,
    runtime: &dyn ScheduleRuntime,
) {
    if !status.enabled || !status.after_reset {
        return;
    }
    let armed = (|| -> Result<bool, CoreError> {
        let root = resolved_root(&paths.data_dir)?;
        let Some(ledger)=load(&root)? else {return Ok(false)};
        if ledger.probe.is_none() { append_warning(status,"Legacy passive reset plan: re-enable to observe usage automatically without the desktop."); }
        else if ledger.probe.as_ref().is_some_and(|p| !p.blocked.is_empty()) {
            append_warning(status,"Some accounts are paused after an unsuccessful usage check. Read their live quota successfully or re-enable the plan to resume.");
        }
        let Some(mode) = ledger.mode else {
            return Ok(false);
        };
        if mode.bindings.is_none() {
            append_warning(status, REENABLE_BINDINGS);
            return Ok(false);
        }
        status_matches(
            paths,
            status,
            &mode,
            runtime.platform(),
            &expected_task_executable(runtime)?,
        )
    })()
    .unwrap_or(false);
    if !armed {
        append_warning(status, "Reset-triggered native task is installed, but its ledger is not confirmed active; repair the data directory and re-enable the plan.");
    }
}
pub(super) fn random_delay(max: i64) -> Result<i64, CoreError> {
    if max == 0 {
        return Ok(0);
    }
    let mut bytes = [0u8; 4];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| CoreError::Internal("Random delay unavailable".into()))?;
    Ok(i64::from(u32::from_le_bytes(bytes)) % (max + 1))
}
fn observe(
    ledger: &mut Ledger,
    rows: &[CodexQuotaEntry],
    now: i64,
    mut delay: impl FnMut(i64) -> Result<i64, CoreError>,
) -> Result<bool, CoreError> {
    let Some(mode) = ledger.mode.as_ref() else {
        return Ok(false);
    };
    let mut changed = false;
    for row in rows {
        if row.scope != AccountScope::Headless
            || row.source != CodexQuotaSource::LiveHttp
            || row.error.is_some()
            || !mode.selects(&row.alias)
            || validate_alias(&row.alias).is_err()
            || row.codex_home.trim().is_empty()
        {
            continue;
        }
        let Some(owner) = row.quota_identity.as_deref().filter(|id| digest_shape(id)) else {
            continue;
        };
        if !mode.bound_matches(&row.alias, owner, &row.codex_home) {
            continue;
        }
        let Some(at) = time(row.snapshot_at.as_deref())
            .filter(|at| *at <= now && now.saturating_sub(*at) <= MAX_AGE_SECS)
        else {
            continue;
        };
        // A duplicate same-owner slot must not arm a second event. Never evict the
        // consumed watermark to make room for additional owners.
        if !ledger.owners.contains_key(owner) && ledger.owners.len() >= MAX_OWNERS {
            continue;
        }
        let slot = ledger.owners.entry(owner.to_owned()).or_default();
        if at <= slot.last_observed {
            continue;
        }
        slot.last_observed = at;
        if let Some(probe) = &mut ledger.probe {
            probe.blocked.remove(owner);
        }
        changed = true;
        let boundary = row
            .windows
            .five_hour
            .as_ref()
            .filter(|w| valid_pct(w) && w.remaining_pct < 100.0)
            .and_then(|w| time(w.reset_at.as_deref()))
            .filter(|reset| *reset > now && reset.saturating_sub(at) <= MAX_WINDOW_SECS);
        let Some(reset_at) = boundary else {
            // An already-due event stays eligible for the one post-due verification;
            // a newer pre-boundary incompatible observation cancels its prediction.
            if slot
                .pending
                .as_ref()
                .is_some_and(|event| at < event.reset_at)
            {
                slot.pending = None;
            }
            continue;
        };
        if reset_at <= slot.consumed_through.saturating_add(RESET_DRIFT_SECS) {
            continue;
        }
        if let Some(event) = slot
            .pending
            .as_mut()
            .filter(|event| event.reset_at.abs_diff(reset_at) <= RESET_DRIFT_SECS as u64)
        {
            // Keep the original jitter draw; never dispatch before the latest known boundary.
            if reset_at > event.reset_at {
                event.due_at = event.due_at.saturating_add(reset_at - event.reset_at);
                event.reset_at = reset_at;
                event.observed_at = at;
            }
            continue;
        }
        let jitter = delay(i64::from(mode.jitter_mins) * 60)?;
        if !(0..=i64::from(mode.jitter_mins) * 60).contains(&jitter) {
            return Err(invalid("Invalid reset warmup delay"));
        }
        slot.pending = Some(Event {
            alias: row.alias.clone(),
            home: digest(&row.codex_home),
            observed_at: at,
            reset_at,
            due_at: reset_at.saturating_add(jitter),
        });
    }
    Ok(changed)
}
/// Record only already-requested, successful direct readings. No additional HTTP
/// or model work is launched by this hook, and ordinary disabled mode writes nothing.
pub fn observe_reset_quota(paths: &Paths, entries: &[CodexQuotaEntry]) -> Result<(), CoreError> {
    let root = resolved_root(&paths.data_dir)?;
    if load(&root)?.is_none_or(|l| l.mode.is_none()) {
        return Ok(());
    }
    let _lock = OperationLock::at(&root, LOCK)?;
    let Some(mut ledger) = load(&root)? else {
        return Ok(());
    };
    if observe(&mut ledger, entries, Utc::now().timestamp(), random_delay)? {
        save(&root, &ledger)?;
    }
    Ok(())
}
fn claim(ledger: &mut Ledger, now: i64) -> (Vec<(String, Event)>, bool) {
    if ledger
        .mode
        .as_ref()
        .and_then(|m| m.bindings.as_ref())
        .is_none()
    {
        return (vec![], false);
    }
    let mut due = vec![];
    let mut changed = false;
    let mut candidates = ledger
        .owners
        .iter()
        .filter_map(|(owner, state)| {
            state
                .pending
                .as_ref()
                .filter(|e| e.due_at <= now)
                .map(|e| (e.due_at, owner.clone()))
        })
        .collect::<Vec<_>>();
    candidates.sort();
    for (_, owner) in candidates {
        let state = ledger.owners.get_mut(&owner).unwrap();
        let event = state.pending.as_ref().unwrap();
        if now.saturating_sub(event.due_at) <= LATE_SECS && due.len() >= MAX_BATCH {
            continue;
        }
        let event = state.pending.take().unwrap();
        state.consumed_through = state.consumed_through.max(event.reset_at);
        changed = true;
        // Drop overdue wakes, rather than warming a potentially already-used new window.
        if now.saturating_sub(event.due_at) <= LATE_SECS {
            due.push((owner, event));
        }
    }
    (due, changed)
}
// Reserve the polling tick durably before HTTP. Exclude all pending owners
// (including due claims just detached from the ledger). Due owners use a
// single identity-locked verification request instead of being sampled twice.
fn reserve_probe(
    ledger: &mut Ledger,
    due: &[(String, Event)],
    now: i64,
) -> Option<(BTreeSet<String>, String)> {
    ledger.mode.as_ref()?.bindings.as_ref()?;
    let p = ledger.probe.as_mut()?;
    if now.saturating_sub(p.last_tick) < i64::from(RESET_TICK_MINS) * 60 - 5
        || p.blocked.len() >= MAX_OWNERS
    {
        return None;
    }
    p.last_tick = now;
    let mut skip = p.blocked.clone();
    skip.extend(
        ledger
            .owners
            .iter()
            .filter(|(_, v)| v.pending.is_some())
            .map(|(k, _)| k.clone()),
    );
    skip.extend(due.iter().map(|(k, _)| k.clone()));
    Some((skip, p.cursor.clone()))
}
fn apply_samples(
    ledger: &mut Ledger,
    rows: Vec<(String, CodexQuotaEntry)>,
    now: i64,
    mut delay: impl FnMut(i64) -> Result<i64, CoreError>,
) -> Result<(), CoreError> {
    for (owner, row) in rows {
        if !ledger
            .mode
            .as_ref()
            .is_some_and(|m| m.bound_matches(&row.alias, &owner, &row.codex_home))
        {
            continue;
        }
        let Some(p) = &mut ledger.probe else {
            return Ok(());
        };
        p.cursor.clone_from(&owner);
        if row.error.is_some() || row.quota_identity.as_deref() != Some(&owner) {
            if p.blocked.len() < MAX_OWNERS {
                p.blocked.insert(owner);
            }
            continue;
        }
        observe(ledger, std::slice::from_ref(&row), now, &mut delay)?;
    }
    Ok(())
}
fn verified_after_due(row: &CodexQuotaEntry, owner: &str, event: &Event, now: i64) -> bool {
    let Some(at) = time(row.snapshot_at.as_deref()) else {
        return false;
    };
    let Some(five) = row.windows.five_hour.as_ref() else {
        return false;
    };
    let Some(seven) = row.windows.seven_day.as_ref() else {
        return false;
    };
    row.error.is_none()
        && row.source == CodexQuotaSource::LiveHttp
        && row.scope == AccountScope::Headless
        && row.alias == event.alias
        && row.quota_identity.as_deref() == Some(owner)
        && digest(&row.codex_home) == event.home
        && at >= event.reset_at
        && at <= now
        && now.saturating_sub(at) <= MAX_AGE_SECS
        && now >= event.due_at
        && now.saturating_sub(event.due_at) <= LATE_SECS
        && row.ordinary_usage_allowed == Some(true)
        && valid_pct(five)
        && five.remaining_pct == 100.0
        && five.reset_at.as_deref().is_none_or(|raw| {
            time(Some(raw)).is_some_and(|next| {
                next > at && next > event.reset_at && next.saturating_sub(at) <= MAX_WINDOW_SECS
            })
        })
        && valid_pct(seven)
        && seven.remaining_pct > 0.0
}
fn status_matches(
    paths: &Paths,
    status: &ScheduleWarmupData,
    mode: &Mode,
    platform: SchedulePlatform,
    executable: &Path,
) -> Result<bool, CoreError> {
    // Verify the currently installed task, including which data directory it owns.
    if !status.enabled
        || !status.after_reset
        || status.accounts != mode.accounts
        || status.all != mode.all
        || status.jitter_mins != mode.jitter_mins
        || !((status.interval_mins == Some(RESET_TICK_MINS) && status.cron.is_none())
            || (status.interval_mins.is_none() && status.cron.as_deref() == Some("*/5 * * * *")))
    {
        return Ok(false);
    }
    let plan = Plan {
        fleet_tick: mode.fleet_tick.clone(),
        after_reset: true,
        jitter_mins: mode.jitter_mins,
        schedule: Schedule::Interval(RESET_TICK_MINS),
        targets: if mode.all {
            Targets::All
        } else {
            Targets::Accounts(mode.accounts.clone())
        },
        bindings: mode.bindings.clone(),
    };
    matches_native_command(paths, status, &plan, platform, executable)
}
pub(super) fn matches_native_command(
    paths: &Paths,
    status: &ScheduleWarmupData,
    plan: &Plan,
    platform: SchedulePlatform,
    executable: &Path,
) -> Result<bool, CoreError> {
    let Some(command) = status.command.as_deref() else {
        return Ok(false);
    };
    let expected = scheduled_command(executable, &absolute_path(&paths.data_dir, platform)?, plan)?;
    Ok(match status.backend {
        Some(ScheduleBackend::Schtasks) if platform == SchedulePlatform::Windows => {
            split_windows_command(command) == expected
        }
        Some(ScheduleBackend::SystemdUser) if platform == SchedulePlatform::Linux => {
            command == systemd_exec_start(&expected)
        }
        Some(ScheduleBackend::Crontab) if platform == SchedulePlatform::Linux => {
            parse_cron_line(&cron_line(&plan.schedule, &expected)?)
                .is_some_and(|(_, generated)| command == generated)
        }
        _ => false,
    })
}
/// Expected executable for this installed acct binary (no PATH search or extra tool execution).
pub(super) fn expected_task_executable(
    runtime: &dyn ScheduleRuntime,
) -> Result<PathBuf, CoreError> {
    let exe = absolute_path(&runtime.exe_path()?, runtime.platform())?;
    if runtime.platform() == SchedulePlatform::Windows {
        if !exe
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("acct.exe"))
        {
            return Err(invalid(
                "Reset-triggered schedule requires the installed acct executable",
            ));
        }
        Ok(exe.with_file_name(WINDOWS_LAUNCHER))
    } else {
        Ok(exe)
    }
}
/// Entry point for the explicitly configured native scheduler only.
/// Hold the scheduler transition lock during dispatch, claim durably before any
/// provider call, and acquire the exact slot lock around verification and warmup.
pub fn run_reset_warmup(
    paths: &Paths,
    aliases: &[String],
    all: bool,
    jitter_mins: u32,
    timeout_secs: u64,
) -> Result<BatchResult<WarmupData>, CoreError> {
    run_reset_tick(paths, aliases, all, jitter_mins, timeout_secs, None)
}
pub(super) fn run_reset_tick(
    paths: &Paths,
    aliases: &[String],
    all: bool,
    jitter_mins: u32,
    timeout_secs: u64,
    ticket: Option<&str>,
) -> Result<BatchResult<WarmupData>, CoreError> {
    let runtime = RealRuntime;
    let _schedule = schedule_lock(&runtime)?;
    let plan = fleet::bound_plan(paths, &runtime, ticket)?;
    let mode = Mode::from_plan(&plan);
    if !plan.after_reset
        || !mode.valid()
        || mode.all != all
        || mode.accounts != aliases
        || mode.jitter_mins != jitter_mins
    {
        return Err(CoreError::blocked(
            "The reset-triggered warmup plan was changed; re-enable it explicitly",
        ));
    }
    let status = match runtime.platform() {
        SchedulePlatform::Windows => windows_status(&runtime)?,
        SchedulePlatform::Linux => linux_status(&runtime)?,
    };
    let executable = expected_task_executable(&runtime)?;
    if !status_matches(paths, &status, &mode, runtime.platform(), &executable)? {
        return Err(CoreError::blocked(
            "The reset-triggered warmup was disabled or changed",
        ));
    }
    let root = resolved_root(&paths.data_dir)?;
    let (due, probe) = {
        let _lock = OperationLock::at(&root, LOCK)?;
        let mut ledger =
            load(&root)?.ok_or_else(|| CoreError::blocked("Reset warmup is not armed"))?;
        if ledger.mode.as_ref() != Some(&mode) {
            return Err(CoreError::blocked(
                "The reset warmup configuration does not match",
            ));
        }
        let now = Utc::now().timestamp();
        let (due, changed) = claim(&mut ledger, now);
        let probe = reserve_probe(&mut ledger, &due, now);
        if changed || probe.is_some() {
            save(&root, &ledger)?;
        } // absolutely no dispatch before durable claim
        (due, probe)
    };
    let mut data = WarmupData {
        results: Vec::new(),
    };
    let mut warnings = vec![];
    if let Some((skip, cursor)) = probe {
        // Query only after native task, local role, ledger mode and poll tick are verified.
        let aliases = mode
            .bindings
            .as_ref()
            .unwrap()
            .iter()
            .filter(|b| b.owner.is_some())
            .map(|b| b.alias.clone())
            .collect::<Vec<_>>();
        match quota::direct::scheduled_usage(
            paths,
            quota::direct::ScheduledUsageFilter {
                aliases: &aliases,
                skip: &skip,
                cursor: &cursor,
                limit: MAX_BATCH,
                already_locked_slot: None,
            },
            timeout_secs,
            |alias, owner, home| mode.bound_matches(alias, owner, home),
        ) {
            Ok(sample) => {
                warnings.extend(sample.skipped);
                let rows = sample.rows;
                if !rows.is_empty() {
                    let errors = rows.iter().filter(|(_, r)| r.error.is_some()).count();
                    let _lock = OperationLock::at(&root, LOCK)?;
                    let mut current = load(&root)?
                        .ok_or_else(|| CoreError::blocked("Reset warmup is not armed"))?;
                    if current.mode.as_ref() != Some(&mode) {
                        return Err(CoreError::blocked("Reset plan changed during observation"));
                    }
                    apply_samples(&mut current, rows, Utc::now().timestamp(), random_delay)?;
                    save(&root, &current)?;
                    if errors > 0 {
                        warnings.push(format!(
                            "{errors} account(s) paused after an unsuccessful scheduled usage read"
                        ));
                    }
                }
            }
            Err(e) => warnings.push(format!("Scheduled usage sampling was unavailable: {e}")),
        }
    }
    if due.is_empty() {
        return Ok((data, ExitCode::Success, warnings, None));
    }
    let headless = Headless::from_paths(paths)?;
    let options = QuotaOptions {
        timeout_secs,
        ..Default::default()
    };
    for (owner, event) in due {
        let admitted =
            headless.warmup_reset_checked(&event.alias, &options, |raw_owner, home, slot| {
                let now = Utc::now().timestamp();
                if !mode.bound_matches(&event.alias, raw_owner, home)
                    || raw_owner != owner
                    || digest(home) != event.home
                    || now.saturating_sub(event.due_at) > LATE_SECS
                {
                    return Ok(false);
                }
                let rows = quota::direct::scheduled_usage(
                    paths,
                    quota::direct::ScheduledUsageFilter {
                        aliases: std::slice::from_ref(&event.alias),
                        skip: &BTreeSet::new(),
                        cursor: "",
                        limit: 1,
                        already_locked_slot: Some(slot),
                    },
                    timeout_secs,
                    |alias, actual_owner, home| {
                        mode.bound_matches(alias, actual_owner, home)
                            && actual_owner == owner
                            && digest(home) == event.home
                    },
                )?
                .rows;
                Ok(rows.len() == 1
                    && rows[0].0 == owner
                    && verified_after_due(&rows[0].1, &owner, &event, Utc::now().timestamp()))
            });
        match admitted {
            Ok(Some(result)) => data.results.push(result),
            Ok(None) => warnings.push(format!(
                "{}: reset warmup skipped; current window, identity or capacity was not confirmed",
                event.alias
            )),
            Err(error) => data.results.push(WarmupResult {
                alias: event.alias,
                windows: Default::default(),
                error: Some(error.error_info()),
            }),
        }
    }
    let failures = data.results.iter().filter(|r| r.error.is_some()).count();
    let code = if failures == 0 {
        ExitCode::Success
    } else if failures < data.results.len() {
        ExitCode::PartialFailure
    } else {
        ExitCode::GeneralError
    };
    let error = (failures > 0).then(|| ErrorInfo {
        code: if code == ExitCode::PartialFailure {
            acct_protocol::error_codes::PARTIAL_FAILURE.into()
        } else {
            "COMMAND_FAILED".into()
        },
        message: "One or more reset-triggered warmup events failed; they will not be retried"
            .into(),
        details: None,
    });
    Ok((data, code, warnings, error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use acct_protocol::CodexQuotaWindows;
    use chrono::SecondsFormat;

    fn stamp(at: i64) -> String {
        DateTime::from_timestamp(at, 0)
            .unwrap()
            .to_rfc3339_opts(SecondsFormat::Secs, true)
    }
    fn fixture(alias: &str, owner: &str, at: i64, reset: i64, pct: f64) -> CodexQuotaEntry {
        CodexQuotaEntry {
            alias: alias.into(),
            quota_identity: Some(owner.into()),
            scope: AccountScope::Headless,
            codex_home: format!("/fixture/{alias}"),
            email: None,
            plan: None,
            source: CodexQuotaSource::LiveHttp,
            snapshot_at: Some(stamp(at)),
            ordinary_usage_allowed: Some(true),
            rate_limit_reset_credits: None,
            windows: CodexQuotaWindows {
                five_hour: Some(QuotaWindow {
                    remaining_pct: pct,
                    reset_at: Some(stamp(reset)),
                    reset_in_secs: None,
                }),
                seven_day: Some(QuotaWindow {
                    remaining_pct: 50.0,
                    reset_at: None,
                    reset_in_secs: None,
                }),
            },
            fallback_reason: None,
            error: None,
        }
    }
    fn ledger(owner: &str, aliases: &[&str]) -> Ledger {
        Ledger {
            probe: None,
            mode: Some(Mode {
                fleet_tick: None,
                all: true,
                accounts: vec![],
                jitter_mins: 20,
                bindings: Some(
                    aliases
                        .iter()
                        .map(|alias| BoundSlot {
                            alias: (*alias).into(),
                            owner: Some(owner.into()),
                            home: digest(&fixture(alias, owner, 1, 2, 50.0).codex_home),
                        })
                        .collect(),
                ),
            }),
            owners: BTreeMap::new(),
        }
    }

    #[test]
    fn arms_only_prior_known_consumed_live_window_and_chooses_jitter_once_per_owner() {
        let owner = "a".repeat(64);
        let now = 1_800_000_000;
        let reset = now + 600;
        let row = fixture("first", &owner, now, reset, 70.0);
        let mut ledger = ledger(&owner, &["first", "second"]);
        for invalid in [
            CodexQuotaEntry {
                scope: AccountScope::Desktop,
                ..row.clone()
            },
            CodexQuotaEntry {
                quota_identity: None,
                ..row.clone()
            },
            CodexQuotaEntry {
                source: CodexQuotaSource::RolloutCache,
                ..row.clone()
            },
            fixture("first", &owner, now, reset, 100.0),
            fixture("first", &owner, now, now - 1, 20.0),
        ] {
            let _ = observe(&mut ledger, &[invalid], now, |_| {
                panic!("must not choose jitter")
            })
            .unwrap();
        }
        // Use a newer observation after the previous non-event timestamps.
        let row = fixture("first", &owner, now + 1, reset, 70.0);
        assert!(observe(&mut ledger, &[row], now + 1, |max| {
            assert_eq!(max, 1200);
            Ok(120)
        })
        .unwrap());
        let duplicate = fixture("second", &owner, now + 2, reset + 2, 60.0);
        observe(&mut ledger, &[duplicate], now + 2, |_| {
            panic!("must not reroll jitter")
        })
        .unwrap();
        let event = ledger.owners[&owner].pending.as_ref().unwrap();
        assert_eq!(event.alias, "first");
        assert_eq!(event.due_at, reset + 122);
        assert!(claim(&mut ledger, reset + 121).0.is_empty());
        let claimed = claim(&mut ledger, reset + 122).0;
        assert_eq!(claimed.len(), 1);
        // Actual file round trip: restart cannot dispatch the previously claimed event.
        let dir = tempfile::tempdir().unwrap();
        let root = resolved_root(dir.path()).unwrap();
        save(&root, &ledger).unwrap();
        let mut restarted = load(&root).unwrap().unwrap();
        assert!(claim(&mut restarted, reset + 123).0.is_empty());
        assert_eq!(restarted.owners[&owner].consumed_through, reset + 2);
        // A drifting reported boundary for the consumed window cannot rearm it.
        restarted.owners.get_mut(&owner).unwrap().last_observed = now;
        let drift = fixture("first", &owner, now + 4, reset + 30, 75.0);
        observe(&mut restarted, &[drift], now + 4, |_| {
            panic!("consumed event")
        })
        .unwrap();
        assert!(restarted.owners[&owner].pending.is_none());
    }

    #[test]
    fn rejects_late_unknown_wrong_identity_and_used_or_exhausted_post_due_window() {
        let owner = "b".repeat(64);
        let now = 1_800_100_000;
        let reset = now + 600;
        let mut ledger = ledger(&owner, &["slot"]);
        let row = fixture("slot", &owner, now, reset, 25.0);
        observe(&mut ledger, &[row], now, |_| Ok(0)).unwrap();
        let event = ledger.owners[&owner].pending.clone().unwrap();
        let fresh = fixture("slot", &owner, reset + 1, reset + 18_000, 100.0);
        assert!(verified_after_due(&fresh, &owner, &event, reset + 1));
        for invalid in [
            fixture("slot", &owner, reset - 1, reset + 18_000, 100.0),
            fixture("other", &owner, reset + 1, reset + 18_000, 100.0),
            fixture("slot", &"c".repeat(64), reset + 1, reset + 18_000, 100.0),
            fixture("slot", &owner, reset + 1, reset + 18_000, 99.0),
            fixture("slot", &owner, reset + 1, reset, 100.0),
            fixture(
                "slot",
                &owner,
                reset + 1,
                reset + MAX_WINDOW_SECS + 2,
                100.0,
            ),
            CodexQuotaEntry {
                ordinary_usage_allowed: None,
                ..fresh.clone()
            },
            CodexQuotaEntry {
                windows: CodexQuotaWindows {
                    seven_day: None,
                    ..fresh.windows.clone()
                },
                ..fresh.clone()
            },
            CodexQuotaEntry {
                windows: CodexQuotaWindows {
                    seven_day: Some(QuotaWindow {
                        remaining_pct: 0.0,
                        reset_at: None,
                        reset_in_secs: None,
                    }),
                    ..fresh.windows.clone()
                },
                ..fresh.clone()
            },
        ] {
            assert!(!verified_after_due(&invalid, &owner, &event, reset + 1));
        }
        assert!(claim(&mut ledger, reset + LATE_SECS + 1).0.is_empty());
        assert_eq!(ledger.owners[&owner].consumed_through, reset);
        assert!(ledger.owners[&owner].pending.is_none());
    }

    #[test]
    fn disabled_mode_does_not_arm_and_newer_pre_reset_observation_cancels_old_window() {
        let owner = "d".repeat(64);
        let now = 1_800_200_000;
        let mut ledger = ledger(&owner, &["slot"]);
        let row = fixture("slot", &owner, now, now + 600, 50.0);
        observe(&mut ledger, &[row], now, |_| Ok(10)).unwrap();
        observe(
            &mut ledger,
            &[fixture("slot", &owner, now + 1, now + 600, 100.0)],
            now + 1,
            |_| panic!("no reroll"),
        )
        .unwrap();
        assert!(ledger.owners[&owner].pending.is_none());
        ledger.mode = None;
        assert!(!observe(
            &mut ledger,
            &[fixture("slot", &owner, now + 2, now + 800, 40.0)],
            now + 2,
            |_| panic!("disabled")
        )
        .unwrap());
    }

    #[test]
    fn installed_mode_binds_exact_command_and_data_dir_and_disable_clears_pending() {
        let temp = tempfile::tempdir().unwrap();
        let paths = Paths::from_dirs(
            temp.path().join("home"),
            temp.path().join("data"),
            None,
            None,
        );
        let h = Headless::from_paths(&paths).unwrap();
        let home = h.init_headless_dir("slot").unwrap();
        let raw = crate::codex::tests::auth("fixture-e", 1);
        std::fs::write(home.join("auth.json"), &raw).unwrap();
        let owner = parse_auth(&raw).unwrap().owner();
        let plan = Plan::new(
            &paths,
            WarmupScheduleRequest {
                after_reset: true,
                all: true,
                jitter_mins: 10,
                ..Default::default()
            },
        )
        .unwrap();
        prepare_transition(&paths, Some(&plan))
            .unwrap()
            .unwrap()
            .activate()
            .unwrap();
        let mode = Mode::from_plan(&plan);
        let executable = temp.path().join("Program Files").join("acct");
        let command = scheduled_command(
            &executable,
            &absolute_path(&paths.data_dir, SchedulePlatform::Windows).unwrap(),
            &plan,
        )
        .unwrap();
        // Actual production renderers and readback parsers, including crontab's exact redirect.
        let xml = format!("<Task><Triggers><Repetition><Interval>PT5M</Interval></Repetition></Triggers><Actions><Exec><Command>{}</Command><Arguments>{}</Arguments></Exec></Actions></Task>", command[0], windows_command_line(&command[1..]));
        let windows = parse_task_xml(&xml);
        let service = systemd_service_text(&command);
        let timer = systemd_timer_text(&plan.schedule).unwrap();
        let mut systemd = scheduled_data(
            &plan,
            ScheduleBackend::SystemdUser,
            "fixture",
            &unit_value(&service, "ExecStart").unwrap(),
            None,
        );
        (systemd.interval_mins, systemd.cron) = parse_timer(&timer);
        let cron_line_text = cron_line(&plan.schedule, &command).unwrap();
        let (cron, text) = parse_cron_line(&cron_line_text).unwrap();
        let mut crontab = scheduled_data(&plan, ScheduleBackend::Crontab, "fixture", &text, None);
        crontab.interval_mins = None;
        crontab.cron = Some(cron);
        for (mut status, platform) in [
            (windows, SchedulePlatform::Windows),
            (systemd, SchedulePlatform::Linux),
            (crontab, SchedulePlatform::Linux),
        ] {
            assert!(status_matches(&paths, &status, &mode, platform, &executable).unwrap());
            let original = status.command.clone();
            for foreign in [
                {
                    let mut x = command.clone();
                    x[0] = temp.path().join("other-acct").to_string_lossy().into();
                    x
                },
                {
                    let mut x = command.clone();
                    x[3] = temp.path().join("other").to_string_lossy().into();
                    x
                },
                {
                    let mut x = command.clone();
                    x.insert(1, "--config".into());
                    x.insert(2, "unsafe".into());
                    x
                },
            ] {
                status.command = Some(match status.backend.unwrap() {
                    ScheduleBackend::Schtasks => windows_command_line(&foreign),
                    ScheduleBackend::SystemdUser => systemd_exec_start(&foreign),
                    ScheduleBackend::Crontab => {
                        parse_cron_line(&cron_line(&plan.schedule, &foreign).unwrap())
                            .unwrap()
                            .1
                    }
                });
                assert!(!status_matches(&paths, &status, &mode, platform, &executable).unwrap());
            }
            status.command = original.clone();
            if status.backend == Some(ScheduleBackend::Crontab) {
                status.command = original
                    .as_ref()
                    .map(|line| line.replace(">/dev/null 2>&1", ">/tmp/other 2>&1"));
                assert!(!status_matches(&paths, &status, &mode, platform, &executable).unwrap());
            }
            status.command = original;
            status.enabled = false;
            assert!(!status_matches(&paths, &status, &mode, platform, &executable).unwrap());
        }
        let root = resolved_root(&paths.data_dir).unwrap();
        let mut ledger = load(&root).unwrap().unwrap();
        let now = 1_800_300_000;
        observe(
            &mut ledger,
            &[CodexQuotaEntry {
                codex_home: crate::journal::home_string(&home),
                ..fixture("slot", &owner, now, now + 500, 50.0)
            }],
            now,
            |_| Ok(0),
        )
        .unwrap();
        save(&root, &ledger).unwrap();
        prepare_transition(&paths, None)
            .unwrap()
            .unwrap()
            .activate()
            .unwrap();
        let disabled = load(&root).unwrap().unwrap();
        assert!(disabled.mode.is_none() && disabled.owners[&owner].pending.is_none());
    }

    #[test]
    fn staged_transition_crash_is_disarmed_and_preserves_consumed_watermark() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_dirs(tmp.path().join("home"), tmp.path().join("data"), None, None);
        let h = Headless::from_paths(&paths).unwrap();
        let home = h.init_headless_dir("slot").unwrap();
        let raw = crate::codex::tests::auth("fixture-f", 1);
        std::fs::write(home.join("auth.json"), &raw).unwrap();
        let owner = parse_auth(&raw).unwrap().owner();
        let plan = Plan::new(
            &paths,
            WarmupScheduleRequest {
                after_reset: true,
                all: true,
                ..Default::default()
            },
        )
        .unwrap();
        prepare_transition(&paths, Some(&plan))
            .unwrap()
            .unwrap()
            .activate()
            .unwrap();
        let root = resolved_root(&paths.data_dir).unwrap();
        let mut ledger = load(&root).unwrap().unwrap();
        let now = 1_800_400_000;
        observe(
            &mut ledger,
            &[CodexQuotaEntry {
                codex_home: crate::journal::home_string(&home),
                ..fixture("slot", &owner, now, now + 500, 20.0)
            }],
            now,
            |_| Ok(0),
        )
        .unwrap();
        assert_eq!(claim(&mut ledger, now + 500).0.len(), 1);
        observe(
            &mut ledger,
            &[CodexQuotaEntry {
                codex_home: crate::journal::home_string(&home),
                ..fixture("slot", &owner, now + 501, now + 1000, 30.0)
            }],
            now + 501,
            |_| Ok(0),
        )
        .unwrap();
        assert!(ledger.owners[&owner].pending.is_some());
        save(&root, &ledger).unwrap();
        // A crash between scheduler mutation and activation leaves the on-disk stage unarmed.
        let stage = prepare_transition(&paths, Some(&plan)).unwrap().unwrap();
        drop(stage);
        let mut restarted = load(&root).unwrap().unwrap();
        assert!(restarted.mode.is_none());
        assert!(restarted.owners[&owner].pending.is_none());
        assert_eq!(restarted.owners[&owner].consumed_through, now + 500);
        assert!(claim(&mut restarted, now + 1000).0.is_empty());
    }
    #[test]
    fn timer_seeds_its_own_empty_ledger_without_desktop_then_consumes_one_verified_reset() {
        use crate::codex::tests::auth;
        use std::{
            fs,
            sync::atomic::{AtomicUsize, Ordering},
        };
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let paths = Paths::from_dirs(
            root.join("home"),
            root.join("data"),
            Some(root.join("no-desktop")),
            None,
        );
        let h = Headless::from_paths(&paths).unwrap();
        for (alias, generation) in [("a", 1), ("b", 2)] {
            let home = h.init_headless_dir(alias).unwrap();
            fs::write(home.join("auth.json"), auth("same", generation)).unwrap();
        }
        let plan = Plan::new(
            &paths,
            WarmupScheduleRequest {
                after_reset: true,
                all: true,
                ..Default::default()
            },
        )
        .unwrap();
        let mode = Mode::from_plan(&plan);
        let aliases = vec!["a".to_owned(), "b".to_owned()];
        let calls = AtomicUsize::new(0);
        let read = |skip: &BTreeSet<String>, used: u32, after: i64| {
            quota::direct::scheduled_usage_with(&h,
                quota::direct::ScheduledUsageFilter {
                    aliases: &aliases, skip, cursor: "", limit: 4, already_locked_slot: None,
                },
                Duration::from_secs(1),
                |alias, owner, home| mode.bound_matches(alias,owner,home),
                |url,_,_,_| {
                assert!(url.ends_with("/usage"));calls.fetch_add(1,Ordering::Relaxed);
                Ok(serde_json::json!({"rate_limit":{"allowed":true,"primary_window":{"used_percent":used,"limit_window_seconds":18000,"reset_after_seconds":after},"secondary_window":{"used_percent":10,"limit_window_seconds":604800,"reset_after_seconds":20000}}}))
            }).unwrap().rows
        };
        let mut l = Ledger {
            mode: Some(mode.clone()),
            ..Default::default()
        };
        assert!(reserve_probe(&mut l, &[], Utc::now().timestamp()).is_none()); // old mode stays passive
        l.probe = Some(Probe::default());
        let now = Utc::now().timestamp();
        let (skip, _) = reserve_probe(&mut l, &[], now).unwrap();
        let mut rows = read(&skip, 0, 900);
        assert_eq!(rows.len(), 1);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        let owner = rows[0].0.clone();
        // The observation, due verification and persisted event below use one
        // controlled timeline rather than sleeping for a real provider window.
        let retime = |rows: &mut Vec<(String, CodexQuotaEntry)>, at: i64, reset: i64| {
            for (_, r) in rows {
                r.snapshot_at = Some(stamp(at));
                r.windows.five_hour.as_mut().unwrap().reset_at = Some(stamp(reset))
            }
        };
        retime(&mut rows, now, now + 900);
        apply_samples(&mut l, rows, now, |_| Ok(0)).unwrap();
        assert!(l.owners[&owner].pending.is_none()); // a first full window is not a reset
        let (skip, _) = reserve_probe(&mut l, &[], now + 300).unwrap();
        let mut rows = read(&skip, 30, 600);
        retime(&mut rows, now + 300, now + 900);
        apply_samples(&mut l, rows, now + 300, |_| Ok(0)).unwrap();
        save(&root, &l).unwrap();
        let mut restarted = load(&root).unwrap().unwrap();
        let (skip, _) = reserve_probe(&mut restarted, &[], now + 600).unwrap();
        assert!(read(&skip, 20, 300).is_empty());
        let (due, changed) = claim(&mut restarted, now + 900);
        assert!(changed);
        assert_eq!(due.len(), 1);
        let (skip, _) = reserve_probe(&mut restarted, &due, now + 900).unwrap();
        assert!(read(&skip, 0, 18000).is_empty());
        let mut confirmation = read(&BTreeSet::new(), 0, 18000);
        retime(&mut confirmation, now + 900, now + 18900);
        assert!(verified_after_due(
            &confirmation[0].1,
            &owner,
            &due[0].1,
            now + 900
        ));
        assert!(claim(&mut restarted, now + 901).0.is_empty());
        assert_eq!(calls.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn reset_probe_and_due_event_skip_reused_renamed_unknown_and_new_slots() {
        use crate::codex::tests::auth;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_dirs(tmp.path().join("home"), tmp.path().join("data"), None, None);
        let h = Headless::from_paths(&paths).unwrap();
        for (alias, owner) in [
            ("reuse", "old-user"),
            ("rename", "rename-user"),
            ("safe", "safe-user"),
        ] {
            let home = h.init_headless_dir(alias).unwrap();
            std::fs::write(home.join("auth.json"), auth(owner, 1)).unwrap();
        }
        h.init_headless_dir("unknown").unwrap();
        let plan = Plan::new(
            &paths,
            WarmupScheduleRequest {
                after_reset: true,
                all: true,
                ..Default::default()
            },
        )
        .unwrap();
        let mode = Mode::from_plan(&plan);
        let aliases = plan
            .confirmed_bindings()
            .unwrap()
            .iter()
            .filter(|b| b.owner.is_some())
            .map(|b| b.alias.clone())
            .collect::<Vec<_>>();
        assert_eq!(aliases, ["rename", "reuse", "safe"]);
        std::fs::write(
            h.home("reuse").unwrap().join("auth.json"),
            auth("new-user", 1),
        )
        .unwrap();
        h.rename("rename", "moved").unwrap();
        std::fs::write(
            h.home("unknown").unwrap().join("auth.json"),
            auth("first-login", 1),
        )
        .unwrap();
        std::fs::write(
            h.init_headless_dir("later").unwrap().join("auth.json"),
            auth("later-user", 1),
        )
        .unwrap();
        let calls = AtomicUsize::new(0);
        let query = |aliases: &[String]| {
            quota::direct::scheduled_usage_with(&h,
                quota::direct::ScheduledUsageFilter {
                    aliases, skip: &BTreeSet::new(), cursor: "", limit: 4, already_locked_slot: None,
                },
                Duration::from_secs(1),
                |alias, owner, home| mode.bound_matches(alias,owner,home),
                |url,id,_,_| {
                    assert!(url.ends_with("/usage"));
                    assert_eq!(id.owner(), parse_auth(&auth("safe-user", 1)).unwrap().owner());
                    calls.fetch_add(1,Ordering::Relaxed);
                    Ok(serde_json::json!({"rate_limit":{"allowed":true,"primary_window":{"used_percent":50,"limit_window_seconds":18000,"reset_after_seconds":600},"secondary_window":{"used_percent":10,"limit_window_seconds":604800,"reset_after_seconds":20000}}}))
                }
            ).unwrap()
        };
        assert!(query(&[]).rows.is_empty());
        let locked = h.slot_lock("safe").unwrap();
        let blocked = query(&aliases);
        assert!(blocked.rows.is_empty() && blocked.skipped.len() == 3);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        drop(locked);
        let sample = query(&aliases);
        assert_eq!(sample.rows.len(), 1);
        assert_eq!(sample.skipped.len(), 2);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        let (owner, mut safe_row) = sample.rows.into_iter().next().unwrap();
        assert_eq!(safe_row.alias, "safe");
        let now = Utc::now().timestamp();
        let reset_at = now + 600;
        safe_row.snapshot_at = Some(stamp(now));
        safe_row.windows.five_hour.as_mut().unwrap().reset_at = Some(stamp(reset_at));

        // Even an otherwise valid foreground quota row for a later login
        // cannot arm a new reset event under the old fixed plan.
        let mut l = Ledger {
            mode: Some(mode.clone()),
            probe: Some(Probe::default()),
            ..Default::default()
        };
        let new_owner = parse_auth(&auth("new-user", 1)).unwrap().owner();
        let wrong = CodexQuotaEntry {
            alias: "reuse".into(),
            codex_home: crate::journal::home_string(&h.home("reuse").unwrap()),
            quota_identity: Some(new_owner),
            ..safe_row.clone()
        };
        assert!(!observe(&mut l, &[wrong], now, |_| panic!("must not arm new owner")).unwrap());
        assert!(observe(&mut l, &[safe_row.clone()], now, |_| Ok(0)).unwrap());
        // Legacy mode is readable but cannot arm or probe without binding evidence.
        let mut legacy = l.clone();
        legacy.mode.as_mut().unwrap().bindings = None;
        assert!(!observe(&mut legacy, &[safe_row], now + 1, |_| panic!(
            "legacy must not arm"
        ))
        .unwrap());
        assert!(reserve_probe(&mut legacy, &[], now + 1).is_none());
        assert!(claim(&mut legacy, reset_at).0.is_empty());

        let (events, _) = claim(&mut l, reset_at);
        assert_eq!(events.len(), 1);
        let (event_owner, event) = &events[0];
        assert_eq!(event_owner, &owner);
        std::fs::write(
            h.home("safe").unwrap().join("auth.json"),
            auth("replacement", 1),
        )
        .unwrap();
        let result = h
            .warmup_reset_with(
                &event.alias,
                |raw_owner, home, _slot| {
                    Ok(mode.bound_matches(&event.alias, raw_owner, home)
                        && raw_owner == event_owner
                        && digest(home) == event.home)
                },
                |_| panic!("rebound slot must not dispatch"),
                |_, _| None,
            )
            .unwrap();
        assert!(result.is_none());
        assert!(claim(&mut l, reset_at + 1).0.is_empty());
        assert_eq!(l.owners[&owner].consumed_through, reset_at);
    }

    #[test]
    fn errored_seed_is_paused_until_an_explicit_successful_observation() {
        let owner = "a".repeat(64);
        let mut l = ledger(&owner, &["alias"]);
        l.probe = Some(Probe::default());
        let t = 1_800_000_000;
        let mut bad = fixture("alias", &owner, t, t + 700, 55.0);
        bad.error = Some(CoreError::blocked("synthetic").error_info());
        apply_samples(&mut l, vec![(owner.clone(), bad)], t, |_| Ok(0)).unwrap();
        assert!(reserve_probe(&mut l, &[], t).unwrap().0.contains(&owner));
        let successful = fixture("alias", &owner, t + 350, t + 700, 100.0);
        observe(&mut l, &[successful], t + 350, |_| Ok(0)).unwrap();
        assert!(!reserve_probe(&mut l, &[], t + 350)
            .unwrap()
            .0
            .contains(&owner));
    }
}
