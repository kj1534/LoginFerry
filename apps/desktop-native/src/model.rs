//! Shared native desktop state and worker/operation boundary.
//! All device I/O is submitted to the same gate; CPUI frames only declare UI.
use crate::{
    commands,
    quota_history::{self, History},
    store::{DesktopPreferences, DesktopStore},
};
use acct_protocol::{
    AccountEntry, AccountProvider, AccountScope, AccountsData, AccountsListData, AgyQuotaEntry,
    AgyQuotaSource, CodexQuotaEntry, CodexQuotaSource, HostInfo, QuotaData, QuotaWindow,
    StatusData,
};
use acct_transport::{
    discovery::{DeviceConnectivity, DeviceState},
    fleet::{NodeCallOutcome, NodeSnapshot, ProviderReadState, ProviderRoster},
    ManagedNode, NodeTarget,
};
use chrono::{DateTime, Utc};
use cpui::Waker;
use std::{
    collections::{BTreeMap, BTreeSet},
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, TryRecvError},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

const MAX_NODE_JOBS: usize = 4;
#[derive(Default)]
struct Gate {
    global: bool,
    nodes: BTreeSet<String>,
}
type SharedGate = Arc<Mutex<Gate>>;
struct Permit {
    gate: SharedGate,
    node: Option<String>,
}
impl Drop for Permit {
    fn drop(&mut self) {
        if let Ok(mut gate) = self.gate.lock() {
            if let Some(node) = &self.node {
                gate.nodes.remove(node);
            } else {
                gate.global = false;
            }
        }
    }
}
fn acquire(gate: &SharedGate, node: Option<&str>) -> Result<Arc<Permit>, String> {
    let mut state = gate
        .lock()
        .map_err(|_| "操作锁异常，请重新启动应用。".to_owned())?;
    match node {
        Some(id)
            if !state.global && !state.nodes.contains(id) && state.nodes.len() < MAX_NODE_JOBS =>
        {
            state.nodes.insert(id.to_owned());
        }
        None if !state.global && state.nodes.is_empty() => state.global = true,
        _ => return Err("当前设备或应用正在处理其他操作，请稍后重试。".into()),
    }
    Ok(Arc::new(Permit {
        gate: gate.clone(),
        node: node.map(str::to_owned),
    }))
}
/// A job remains exclusive until both the worker is finished and its reply is consumed.
/// Dropping a dialog or receiver cannot release a still-running worker's permit.
pub struct Pending<T> {
    rx: Receiver<Result<T, String>>,
    permit: Option<Arc<Permit>>,
    waker: Option<Waker>,
    consumed: bool,
}
impl<T> Pending<T> {
    pub fn poll(&mut self) -> Option<Result<T, String>> {
        if self.consumed {
            return None;
        }
        let result = match self.rx.try_recv() {
            Ok(value) => Some(value),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err("后台任务异常结束。".into())),
        };
        if result.is_some() {
            self.consumed = true;
            self.permit.take();
            if let Some(w) = &self.waker {
                w.wake();
            }
        }
        result
    }
}
fn start_worker<T: Send + 'static>(
    permit: Option<Arc<Permit>>,
    waker: Option<Waker>,
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<Pending<T>, String> {
    let (tx, rx) = mpsc::channel();
    let active = permit.clone();
    let completion_waker = waker.clone();
    thread::Builder::new()
        .name("loginferry-worker".into())
        .spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(work))
                .unwrap_or_else(|_| Err("后台任务异常终止，请在设备状态中核对结果。".into()));
            let _ = tx.send(result);
            drop(active);
            if let Some(waker) = waker {
                waker.wake();
            }
        })
        .map_err(|e| format!("无法启动后台任务：{e}"))?;
    Ok(Pending {
        rx,
        permit,
        waker: completion_waker,
        consumed: false,
    })
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Slot {
    node: String,
    provider: u8,
    scope: u8,
    alias: String,
}
impl Slot {
    fn of(node: &ManagedNode, row: &AccountEntry) -> Self {
        Self {
            node: node.id.clone(),
            provider: if row.provider == AccountProvider::Codex {
                0
            } else {
                1
            },
            scope: match row.scope {
                Some(AccountScope::Desktop) => 1,
                Some(AccountScope::Headless) => 2,
                None => 0,
            },
            alias: row.alias.clone(),
        }
    }
}
struct Startup {
    nodes: Vec<ManagedNode>,
    preferences: DesktopPreferences,
    history: Option<Vec<u8>>,
    save_pending: Result<BTreeSet<u8>, String>,
}
struct SaveJob {
    node: ManagedNode,
    provider: AccountProvider,
    pending: Pending<commands::automation::AutoSaveOutcome>,
}
struct ProviderRefreshJob {
    expected: commands::CheckedDevice,
    provider: AccountProvider,
    node_revision: u64,
    provider_revision: u64,
    pending: Pending<ProviderRoster>,
}
struct QuotaJob {
    node: ManagedNode,
    host: Option<acct_protocol::HostInfo>,
    row: AccountEntry,
    pending: Pending<NodeCallOutcome<QuotaData>>,
}
/// Desktop state, keyed by the persisted node id *and* complete current node identity.
pub struct Model {
    pub nodes: Vec<ManagedNode>,
    pub snapshots: BTreeMap<String, NodeSnapshot>,
    snapshot_revisions: BTreeMap<String, u64>,
    provider_revisions: BTreeMap<(String, u8), u64>,
    snapshot_sequence: u64,
    pub preferences: DesktopPreferences,
    pub selected: Option<String>,
    pub demo: bool,
    pub notice: Option<String>,
    pub last_updated: Option<String>,
    pub loading: bool,
    gate: SharedGate,
    waker: Option<Waker>,
    wake_deadline: Option<Instant>,
    reload: bool,
    startup: Option<Pending<Startup>>,
    history_loaded: bool,
    refresh_queue: BTreeSet<String>,
    refreshes: Vec<(ManagedNode, Pending<NodeSnapshot>)>,
    provider_refresh_queue: BTreeSet<(String, u8)>,
    provider_refreshes: Vec<ProviderRefreshJob>,
    history: History,
    history_dirty: bool,
    history_write: Option<(Pending<()>, bool)>,
    history_required: bool,
    history_write_failed: bool,
    history_retry_used: bool,
    historical: BTreeSet<Slot>,
    foreground: bool,
    timer: Option<Arc<AtomicBool>>,
    save_due: bool,
    save_queue: Vec<(ManagedNode, AccountProvider)>,
    save_job: Option<SaveJob>,
    save_errors: BTreeMap<u8, String>,
    save_uncertain: BTreeSet<u8>,
    save_guard_loaded: bool,
    save_release: Option<(AccountProvider, Pending<()>, bool)>,
    save_status: BTreeMap<u8, (String, DateTime<Utc>)>,
    save_confirmations: BTreeMap<u8, (ManagedNode, String)>,
    quota_job: Option<QuotaJob>,
    quota_attempts: BTreeMap<Slot, Instant>,
    quota_issues: BTreeMap<Slot, String>,
    quota_rate_limit: BTreeMap<(String, u8), Instant>,
}
impl Model {
    pub fn new(demo: bool) -> Self {
        let mut m = Self {
            nodes: vec![],
            snapshots: BTreeMap::new(),
            snapshot_revisions: BTreeMap::new(),
            provider_revisions: BTreeMap::new(),
            snapshot_sequence: 0,
            preferences: DesktopPreferences::default(),
            selected: None,
            demo,
            notice: None,
            last_updated: None,
            loading: !demo,
            gate: Arc::new(Mutex::new(Gate::default())),
            waker: None,
            wake_deadline: None,
            reload: !demo,
            startup: None,
            history_loaded: demo,
            refresh_queue: BTreeSet::new(),
            refreshes: vec![],
            provider_refresh_queue: BTreeSet::new(),
            provider_refreshes: Vec::new(),
            history: History::default(),
            history_dirty: false,
            history_write: None,
            history_required: false,
            history_write_failed: false,
            history_retry_used: false,
            historical: BTreeSet::new(),
            foreground: true,
            timer: None,
            save_due: true,
            save_queue: vec![],
            save_job: None,
            save_errors: BTreeMap::new(),
            save_uncertain: BTreeSet::new(),
            save_guard_loaded: demo,
            save_release: None,
            save_status: BTreeMap::new(),
            save_confirmations: BTreeMap::new(),
            quota_job: None,
            quota_attempts: BTreeMap::new(),
            quota_issues: BTreeMap::new(),
            quota_rate_limit: BTreeMap::new(),
        };
        if demo {
            m.seed_demo();
        }
        m
    }
    pub fn selected_node(&self) -> Option<&ManagedNode> {
        self.selected
            .as_ref()
            .and_then(|id| self.nodes.iter().find(|n| &n.id == id))
    }
    pub fn node_matches(&self, node: &ManagedNode) -> bool {
        self.nodes.iter().any(|current| current == node)
    }
    pub fn snapshot(&self, id: &str) -> Option<&NodeSnapshot> {
        self.snapshots.get(id)
    }
    pub fn login_check_pending(&self, id: &str, provider: AccountProvider) -> bool {
        self.reload
            || self.startup.is_some()
            || self.refresh_queue.contains(id)
            || self.refreshes.iter().any(|(node, _)| node.id == id)
            || self
                .provider_refresh_queue
                .contains(&(id.to_owned(), provider_key(provider)))
            || self
                .provider_refreshes
                .iter()
                .any(|job| job.expected.node.id == id && job.provider == provider)
            || self
                .save_job
                .as_ref()
                .is_some_and(|job| job.node.id == id && job.provider == provider)
    }
    pub fn snapshot_revision(&self, id: &str) -> u64 {
        self.snapshot_revisions.get(id).copied().unwrap_or(0)
    }
    pub fn provider_revision(&self, id: &str, provider: AccountProvider) -> u64 {
        self.provider_revisions
            .get(&(id.to_owned(), provider_key(provider)))
            .copied()
            .unwrap_or_else(|| self.snapshot_revision(id))
    }
    pub fn provider_checked_at(&self, id: &str, provider: AccountProvider) -> Option<&str> {
        self.snapshot(id)?
            .provider_read(provider)
            .checked_at
            .as_deref()
    }
    fn advance_snapshot_revision(&mut self, id: &str) {
        self.snapshot_sequence = self.snapshot_sequence.saturating_add(1);
        self.snapshot_revisions
            .insert(id.to_owned(), self.snapshot_sequence);
        for provider in [AccountProvider::Codex, AccountProvider::Agy] {
            self.provider_revisions.insert(
                (id.to_owned(), provider_key(provider)),
                self.snapshot_sequence,
            );
        }
    }
    fn advance_provider_revision(&mut self, id: &str, provider: AccountProvider) {
        self.snapshot_sequence = self.snapshot_sequence.saturating_add(1);
        self.provider_revisions.insert(
            (id.to_owned(), provider_key(provider)),
            self.snapshot_sequence,
        );
    }
    pub fn busy(&self, node: Option<&str>) -> bool {
        self.gate
            .lock()
            .map(|g| {
                g.global
                    || match node {
                        Some(id) => g.nodes.contains(id),
                        None => !g.nodes.is_empty(),
                    }
            })
            .unwrap_or(true)
    }
    pub fn can_exit(&self) -> bool {
        !self.busy(None)
            && self.history_write.is_none()
            && !self.history_dirty
            && !self.history_required
            && !self.history_write_failed
    }
    pub fn spawn<T: Send + 'static>(
        &self,
        node: Option<&str>,
        work: impl FnOnce() -> Result<T, String> + Send + 'static,
    ) -> Result<Pending<T>, String> {
        if self.demo {
            return Err("隔离演示：不会执行真实设备或账号操作。".into());
        }
        let expected = match node {
            Some(id) => Some(
                self.nodes
                    .iter()
                    .find(|n| n.id == id)
                    .cloned()
                    .ok_or_else(|| "设备已经移除，请刷新状态。".to_owned())?,
            ),
            None => None,
        };
        start_worker(
            Some(acquire(&self.gate, node)?),
            self.waker.clone(),
            move || {
                if let Some(expected) = expected {
                    let current = DesktopStore::new()
                        .and_then(|s| s.nodes())
                        .map_err(|e| e.to_string())?;
                    if !current.iter().any(|n| n == &expected) {
                        return Err("设备配置或连接已变化，请先刷新状态。".into());
                    }
                }
                work()
            },
        )
    }
    /// Stand-alone update checks and downloads do not hold a device gate; install must use spawn(None,..).
    pub fn spawn_background<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, String> + Send + 'static,
    ) -> Result<Pending<T>, String> {
        if self.demo {
            return Err("隔离演示：不会访问真实更新源。".into());
        }
        start_worker(None, self.waker.clone(), work)
    }
    pub fn report(&mut self, msg: impl Into<String>) {
        self.notice = Some(acct_transport::redact::redact_text(&msg.into(), &[]));
    }
    pub fn refresh(&mut self) {
        if !self.demo {
            self.reload = true;
            self.loading = true;
            self.wake();
        }
    }
    pub fn refresh_node(&mut self, id: &str) {
        if !self.demo && self.nodes.iter().any(|n| n.id == id) {
            self.refresh_queue.insert(id.to_owned());
            self.wake();
        }
    }
    /// Refresh only one provider's account roster. An explicit full refresh is
    /// required first when a trustworthy same-device baseline does not exist.
    pub fn refresh_provider(&mut self, id: &str, provider: AccountProvider) {
        if self.demo {
            return;
        }
        let Some(node) = self.nodes.iter().find(|node| node.id == id && node.enabled) else {
            return;
        };
        if !self.snapshot(id).is_some_and(|snapshot| {
            snapshot.node == *node && quota_history::authoritative(snapshot)
        }) {
            self.report("请先完整刷新设备，确认设备身份后再单独刷新账号状态。");
            return;
        }
        self.provider_refresh_queue
            .insert((id.to_owned(), provider_key(provider)));
        self.wake();
    }
    pub fn set_foreground(&mut self, focused: bool) {
        if focused && !self.foreground {
            self.save_due = true;
            if self.preferences.auto_save_logins && !self.demo {
                if let Some(node) = self
                    .nodes
                    .iter()
                    .find(|n| n.enabled && n.target == NodeTarget::Local)
                {
                    self.refresh_queue.insert(node.id.clone());
                }
            }
            self.wake();
        }
        self.foreground = focused;
    }
    pub fn auto_save_status(&self, provider: AccountProvider) -> String {
        let key = provider_key(provider);
        if !self.save_guard_loaded {
            return "自动保存保护记录未确认；请修复本机记录后重启。".into();
        }
        if !self.preferences.auto_save_logins {
            return if self.save_uncertain.contains(&key) {
                "已关闭；上次保存未确认。核对本机账号后可解除暂停。".into()
            } else {
                "已关闭".into()
            };
        }
        if self.demo {
            return "演示模式，不执行".into();
        }
        if self
            .save_job
            .as_ref()
            .is_some_and(|j| j.provider == provider)
        {
            return "正在检查本机登录…".into();
        }
        if let Some((node, _)) = self.save_confirmations.get(&key) {
            if self.refresh_queue.contains(&node.id)
                || self.refreshes.iter().any(|(n, _)| n == node)
            {
                return "已收到保存回执，等待账号名单核对".into();
            }
            return self
                .save_status
                .get(&key)
                .map(|(message, at)| {
                    format!(
                        "{message} · {}",
                        at.with_timezone(&chrono::Local).format("%m-%d %H:%M")
                    )
                })
                .unwrap_or_else(|| "保存回执已收到，名单尚未确认；请刷新状态".into());
        }
        if self.save_uncertain.contains(&key) {
            return "上次保存结果未确认。请刷新并核对账号；关闭自动保存后手动解除暂停，再按需启用。".into();
        }
        if self.save_queue.iter().any(|(_, p)| *p == provider) || self.save_due {
            return "等待检查本机登录".into();
        }
        self.save_status
            .get(&key)
            .map(|(message, at)| {
                format!(
                    "{message} · {}",
                    at.with_timezone(&chrono::Local).format("%m-%d %H:%M")
                )
            })
            .unwrap_or_else(|| "尚未检查".into())
    }
    pub(crate) fn can_release_auto_save(&self, provider: AccountProvider) -> bool {
        !self.demo
            && self.save_guard_loaded
            && !self.preferences.auto_save_logins
            && self.save_uncertain.contains(&provider_key(provider))
            && self.save_job.is_none()
            && self.save_release.is_none()
            && !self.busy(None)
    }
    pub(crate) fn release_auto_save(&mut self, provider: AccountProvider) {
        if self.can_release_auto_save(provider) {
            match self.spawn(None, move || {
                commands::automation::release_auto_save_pending(provider)
            }) {
                Ok(job) => self.save_release = Some((provider, job, true)),
                Err(_) => self.report("无法解除自动保存暂停；没有发送保存请求。"),
            }
        }
    }
    pub fn auto_save_retry_allowed(&self) -> bool {
        self.preferences.auto_save_logins
            && !self.demo
            && self.foreground
            && !self.loading
            && !self.save_due
            && self.save_queue.is_empty()
            && self.save_job.is_none()
            && self.nodes.iter().any(|n| {
                n.enabled
                    && n.target == NodeTarget::Local
                    && !self.busy(Some(&n.id))
                    && !self.refresh_queue.contains(&n.id)
            })
    }
    /// Request a fresh, local-only readiness check before retrying.
    pub fn request_auto_save(&mut self) {
        if self.auto_save_retry_allowed() {
            let node = self
                .nodes
                .iter()
                .find(|n| n.enabled && n.target == NodeTarget::Local)
                .unwrap();
            self.refresh_queue.insert(node.id.clone());
            // If a save was acknowledged, retry the roster check rather than resubmitting a write.
            self.save_due = self.save_confirmations.is_empty();
            self.wake();
        }
    }
    fn set_save_status(&mut self, provider: AccountProvider, message: impl Into<String>) {
        self.save_status
            .insert(provider_key(provider), (message.into(), Utc::now()));
    }
    pub fn quota_is_historical(&self, node: &ManagedNode, row: &AccountEntry) -> bool {
        self.historical.contains(&Slot::of(node, row))
    }
    pub fn forget_quota(&mut self, node: &ManagedNode, row: &AccountEntry) {
        let slot = Slot::of(node, row);
        self.historical.remove(&slot);
        // Do not automatically reacquire a value while an explicitly confirmed account mutation awaits durable invalidation.
        self.quota_attempts.insert(slot.clone(), Instant::now());
        self.quota_issues.remove(&slot);
        let invalidated = self.history.forget(node, row);
        self.require_history_invalidation(invalidated);
        if let Some(s) = self.snapshots.get_mut(&node.id).filter(|s| &s.node == node) {
            if let Some(data) = s.quota.data.as_mut() {
                match row.provider {
                    AccountProvider::Codex => data
                        .codex
                        .retain(|q| q.alias != row.alias || Some(q.scope) != row.scope),
                    AccountProvider::Agy => data.agy.retain(|q| q.alias != row.alias),
                }
            }
        }
        self.wake();
    }
    pub fn record_quota(&mut self, node: &ManagedNode, data: &QuotaData) {
        if !self.node_matches(node) {
            return;
        }
        let Some(s) = self.snapshots.get(&node.id).filter(|s| &s.node == node) else {
            return;
        };
        for q in &data.codex {
            if let Some(row) =
                quota_history::unique_row(s, AccountProvider::Codex, Some(q.scope), &q.alias)
            {
                if q.error.is_none()
                    && quota_history::codex_receipt_binding(row, q).is_ok()
                    && quota_history::unique_codex_receipt(data, q)
                {
                    self.historical.remove(&Slot::of(node, row));
                    self.quota_issues.remove(&Slot::of(node, row));
                    self.quota_attempts
                        .insert(Slot::of(node, row), Instant::now());
                }
            }
        }
        for q in &data.agy {
            if let Some(row) = quota_history::unique_row(s, AccountProvider::Agy, None, &q.alias) {
                if q.error.is_none() && quota_history::agy_receipt_matches(row, q) {
                    self.historical.remove(&Slot::of(node, row));
                    self.quota_issues.remove(&Slot::of(node, row));
                    self.quota_attempts
                        .insert(Slot::of(node, row), Instant::now());
                }
            }
        }
        if !self.demo {
            self.history_dirty |= self.history.record(s, data);
            self.wake();
        }
    }
    fn wake(&self) {
        if let Some(w) = &self.waker {
            w.wake();
        }
    }
    /// CPUI repaint timers only request a frame; background state needs the
    /// AppControl waker. Coalesce deadlines so repeated UI frames never start
    /// a new sleeper for an already scheduled earlier wake.
    pub fn request_wake_after(&mut self, delay: Duration) {
        if self.demo {
            return;
        }
        let Some(waker) = self.waker.clone() else {
            return;
        };
        let deadline = Instant::now() + delay;
        if self
            .wake_deadline
            .is_some_and(|existing| existing <= deadline)
        {
            return;
        }
        self.wake_deadline = Some(deadline);
        if thread::Builder::new()
            .name("loginferry-deadline".into())
            .spawn(move || {
                thread::sleep(delay);
                waker.wake();
            })
            .is_err()
        {
            self.wake_deadline = None;
        }
    }
    pub fn update(&mut self, waker: Waker) {
        if self
            .wake_deadline
            .is_some_and(|deadline| deadline <= Instant::now())
        {
            self.wake_deadline = None;
        }
        self.waker = Some(waker.clone());
        if self.demo {
            return;
        }
        self.poll_startup();
        self.poll_refreshes();
        self.poll_provider_refreshes();
        self.poll_automation();
        self.poll_history();
        if self.reload && self.startup.is_none() && !self.busy(None) {
            let read_history = !self.history_loaded;
            match self.spawn(None, move || {
                let store = DesktopStore::new().map_err(|e| e.to_string())?;
                let nodes = store.nodes().map_err(|e| e.to_string())?;
                let preferences = store.preferences().map_err(|e| e.to_string())?;
                let history = if read_history {
                    store.quota_history_bytes().ok().flatten()
                } else {
                    None
                };
                let save_pending = (|| {
                    let mut pending = BTreeSet::new();
                    for provider in [AccountProvider::Codex, AccountProvider::Agy] {
                        if store.auto_save_pending(provider).map_err(|_| {
                            "自动保存保护记录无法读取；请修复本机记录后重新启动。".to_owned()
                        })? {
                            pending.insert(provider_key(provider));
                        }
                    }
                    Ok(pending)
                })();
                Ok(Startup {
                    nodes,
                    preferences,
                    history,
                    save_pending,
                })
            }) {
                Ok(job) => {
                    self.startup = Some(job);
                    self.reload = false;
                }
                Err(e) => self.report(e),
            }
        }
        if !self.reload && self.startup.is_none() {
            self.launch_refreshes();
            self.launch_provider_refreshes();
        }
        self.loading = self.reload
            || self.startup.is_some()
            || !self.refresh_queue.is_empty()
            || !self.refreshes.is_empty()
            || !self.provider_refresh_queue.is_empty()
            || !self.provider_refreshes.is_empty();
        self.manage_timer(waker);
        if !self.loading {
            self.launch_automation();
        }
        if self.history_dirty
            && self.history_write.is_none()
            && !self.busy(None)
            && !self.history_write_failed
        {
            let required = self.history_required;
            let bytes = self.history.encode();
            match start_worker(None, self.waker.clone(), move || {
                DesktopStore::new()
                    .and_then(|s| s.save_quota_history_bytes(&bytes))
                    .map_err(|e| e.to_string())
            }) {
                Ok(job) => {
                    self.history_write = Some((job, required));
                    self.history_required = false;
                    self.history_dirty = false;
                }
                Err(e) => {
                    self.history_dirty = false;
                    self.history_failure(required, &e);
                }
            }
        }
    }
    fn poll_startup(&mut self) {
        let Some(result) = self.startup.as_mut().and_then(Pending::poll) else {
            return;
        };
        self.startup = None;
        match result {
            Ok(data) => {
                if !self.history_loaded {
                    self.history = History::decode(data.history.as_deref());
                    self.history_loaded = true;
                }
                match data.save_pending {
                    Ok(pending) => {
                        self.save_guard_loaded = true;
                        self.save_uncertain.extend(pending);
                    }
                    Err(reason) => {
                        self.save_guard_loaded = false;
                        self.report(reason);
                    }
                }
                let changed = data.preferences != self.preferences;
                let local_program_changed = self.preferences.local_acct_bin_path()
                    != data.preferences.local_acct_bin_path();
                self.preferences = data.preferences;
                let mut invalidated = self.history.reconcile_nodes(&data.nodes);
                if local_program_changed {
                    for node in self
                        .nodes
                        .iter()
                        .chain(data.nodes.iter())
                        .filter(|n| matches!(n.target, NodeTarget::Local))
                    {
                        invalidated |= self.history.forget_node(node);
                        self.snapshots.remove(&node.id);
                    }
                }
                self.require_history_invalidation(invalidated);
                self.snapshots
                    .retain(|id, s| data.nodes.iter().any(|n| &n.id == id && s.node == *n));
                self.snapshot_revisions
                    .retain(|id, _| self.snapshots.contains_key(id));
                self.provider_revisions
                    .retain(|(id, _), _| self.snapshots.contains_key(id));
                self.provider_refresh_queue
                    .retain(|(id, _)| self.snapshots.contains_key(id));
                self.historical
                    .retain(|s| self.snapshots.contains_key(&s.node));
                self.quota_attempts
                    .retain(|s, _| self.snapshots.contains_key(&s.node));
                self.quota_issues
                    .retain(|s, _| self.snapshots.contains_key(&s.node));
                self.quota_rate_limit
                    .retain(|(id, _), _| self.snapshots.contains_key(id));
                self.nodes = data.nodes;
                for provider in [AccountProvider::Codex, AccountProvider::Agy] {
                    let key = provider_key(provider);
                    if self
                        .save_confirmations
                        .get(&key)
                        .is_some_and(|(node, _)| !self.node_matches(node))
                    {
                        self.save_confirmations.remove(&key);
                        self.set_save_status(provider, "设备已变更；旧保存回执未采用");
                    }
                }
                if self
                    .selected
                    .as_ref()
                    .is_some_and(|id| !self.nodes.iter().any(|n| &n.id == id))
                {
                    self.selected = None;
                }
                self.refresh_queue.extend(
                    self.nodes
                        .iter()
                        .filter(|n| n.enabled)
                        .map(|n| n.id.clone()),
                );
                if changed || self.foreground {
                    self.save_due = true;
                }
            }
            Err(e) => {
                let nodes = self.nodes.clone();
                for node in &nodes {
                    self.mark_stale(node, "设备配置读取失败，现有状态未确认。");
                }
                self.report(format!("读取桌面配置失败：{e}"));
            }
        }
    }
    fn launch_refreshes(&mut self) {
        let ids = self.refresh_queue.iter().cloned().collect::<Vec<_>>();
        for id in ids {
            if self.busy(Some(&id)) {
                continue;
            }
            let Some(node) = self.nodes.iter().find(|n| n.id == id).cloned() else {
                self.refresh_queue.remove(&id);
                continue;
            };
            let target = id.clone();
            if let Ok(job) = self.spawn(Some(&id), move || commands::refresh_node_state(target)) {
                self.refresh_queue.remove(&id);
                self.refreshes.push((node, job));
            }
        }
    }
    fn poll_refreshes(&mut self) {
        let mut still = Vec::new();
        for (expected, mut job) in std::mem::take(&mut self.refreshes) {
            if let Some(result) = job.poll() {
                if !self.node_matches(&expected) {
                    continue;
                }
                match result {
                    Ok(snapshot) if snapshot.node == expected => self.accept_snapshot(snapshot),
                    Ok(_) => {
                        self.mark_stale(&expected, "返回的设备连接与当前配置不符。");
                        self.report("设备连接已变化，已忽略旧状态。");
                    }
                    Err(e) => {
                        self.mark_stale(&expected, "设备状态刷新失败；显示的旧数据未确认。");
                        self.report(format!("刷新「{}」失败：{e}", expected.name));
                    }
                }
            } else {
                still.push((expected, job));
            }
        }
        self.refreshes = still;
    }
    fn launch_provider_refreshes(&mut self) {
        let queued = self
            .provider_refresh_queue
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        for (id, key) in queued {
            if self.busy(Some(&id)) || self.refresh_queue.contains(&id) {
                continue;
            }
            let Some(node) = self
                .nodes
                .iter()
                .find(|node| node.id == id && node.enabled)
                .cloned()
            else {
                self.provider_refresh_queue.remove(&(id, key));
                continue;
            };
            let provider = if key == provider_key(AccountProvider::Codex) {
                AccountProvider::Codex
            } else {
                AccountProvider::Agy
            };
            if !self.snapshot(&id).is_some_and(|snapshot| {
                snapshot.node == node && quota_history::authoritative(snapshot)
            }) {
                self.provider_refresh_queue.remove(&(id, key));
                self.report("设备身份或状态未确认，请先完整刷新设备。");
                continue;
            }
            let expected = commands::CheckedDevice::new(&node, &self.preferences);
            let worker = commands::CheckedDevice::new(&node, &self.preferences);
            if let Ok(pending) = self.spawn(Some(&id), move || {
                commands::refresh_provider_state(&worker, provider)
            }) {
                self.provider_refresh_queue.remove(&(id.clone(), key));
                self.provider_refreshes.push(ProviderRefreshJob {
                    expected,
                    provider,
                    node_revision: self.snapshot_revision(&id),
                    provider_revision: self.provider_revision(&id, provider),
                    pending,
                });
            }
        }
    }
    fn poll_provider_refreshes(&mut self) {
        let mut still = Vec::new();
        for mut job in std::mem::take(&mut self.provider_refreshes) {
            let Some(result) = job.pending.poll() else {
                still.push(job);
                continue;
            };
            let node = &job.expected.node;
            // A completed newer refresh supersedes this job, even if its
            // executable or configuration changed while this request ran.
            if self.snapshot_revision(&node.id) != job.node_revision
                || self.provider_revision(&node.id, job.provider) != job.provider_revision
            {
                continue;
            }
            let current = self.nodes.iter().find(|n| n.id == node.id);
            if !current.is_some_and(|current| {
                *current == *node && job.expected.matches_current(current, &self.preferences)
            }) {
                // The old job must not replace a newer device snapshot.
                if self
                    .snapshot(&node.id)
                    .is_some_and(|snapshot| snapshot.node == *node)
                {
                    self.invalidate_scoped_boundary(node, "设备配置已变化，请完整刷新设备。");
                }
                continue;
            }
            match result {
                Ok(result) if result.provider == job.provider => {
                    self.accept_provider_roster(node, result)
                }
                _ => self
                    .invalidate_scoped_boundary(node, "设备身份或程序配置未确认，请完整刷新设备。"),
            }
        }
        self.provider_refreshes = still;
    }
    fn invalidate_scoped_boundary(&mut self, node: &ManagedNode, reason: &str) {
        // A host/connection mismatch is not a provider-local error: no cache
        // or revision for the prior boundary may survive as a current grant.
        self.mark_stale(node, reason);
        if let Some(snapshot) = self
            .snapshots
            .get_mut(&node.id)
            .filter(|snapshot| snapshot.node == *node)
        {
            snapshot.quota.data = None;
            snapshot.host = None;
            snapshot.codex_read = Default::default();
            snapshot.agy_read = Default::default();
        }
        let invalidated = self.history.forget_node(node);
        self.require_history_invalidation(invalidated);
        self.historical.retain(|slot| slot.node != node.id);
        self.quota_attempts.retain(|slot, _| slot.node != node.id);
        self.quota_issues.retain(|slot, _| slot.node != node.id);
        self.quota_rate_limit.retain(|(id, _), _| id != &node.id);
        self.report(reason);
    }
    fn accept_provider_roster(&mut self, node: &ManagedNode, result: ProviderRoster) {
        let provider = result.provider;
        let key = provider_key(provider);
        let Some(old) = self.snapshot(&node.id).cloned() else {
            return;
        };
        let mut fresh = old.clone();
        let boundary_reason = if result.host.is_none() {
            match result.error.as_ref().map(|error| error.code.as_str()) {
                Some("SSH_HOST_KEY_UNVERIFIED") => {
                    "SSH 主机密钥未通过验证。请在纳管设备核对可信公钥指纹后完整刷新；未跳过验证。"
                }
                Some("SSH_AUTH_UNVERIFIED") => {
                    "SSH 认证未确认。请检查目标用户与已配置密钥，再完整刷新设备。"
                }
                Some("DEVICE_REFRESH_TIMEOUT") => {
                    "设备连接或回执超时，无法核实设备身份。请检查网络及目标状态后完整刷新。"
                }
                Some("DEVICE_RESPONSE_UNVERIFIED") => {
                    "设备回执未通过协议验证，无法核实设备身份。请检查 acct 版本和路径后完整刷新。"
                }
                _ => "设备连接或回执未确认，无法核实设备身份。请检查连接后完整刷新设备。",
            }
        } else {
            "提供方刷新返回的设备身份或状态与当前快照不一致，请完整刷新设备。"
        };
        let rejected_evidence = result.evidence.clone();
        if fresh.merge_provider_roster(result).is_err() {
            if let Some(snapshot) = self.snapshots.get_mut(&node.id) {
                commands::merge_evidence(&mut snapshot.accounts.evidence, rejected_evidence);
            }
            self.invalidate_scoped_boundary(node, boundary_reason);
            return;
        }
        let matching = quota_history::rows(&fresh)
            .iter()
            .filter(|row| row.provider == provider)
            .filter(|row| {
                quota_history::unique_row(&old, provider, row.scope, &row.alias)
                    .is_some_and(|old| stable_quota_row(old, row))
                    && quota_history::unique_row(&fresh, provider, row.scope, &row.alias)
                        == Some(*row)
            })
            .map(|row| Slot::of(node, row))
            .collect::<BTreeSet<_>>();
        let old_count = quota_history::rows(&old)
            .iter()
            .filter(|row| row.provider == provider)
            .count();
        let new_count = quota_history::rows(&fresh)
            .iter()
            .filter(|row| row.provider == provider)
            .count();
        let same_roster = quota_history::provider_ready(&fresh, provider)
            && matching.len() == old_count
            && matching.len() == new_count;
        self.quota_issues.retain(|slot, _| {
            slot.node != node.id || slot.provider != key || matching.contains(slot)
        });
        self.quota_attempts.retain(|slot, _| {
            slot.node != node.id || slot.provider != key || matching.contains(slot)
        });
        if !same_roster {
            self.quota_rate_limit.remove(&(node.id.clone(), key));
        }
        if let Some(data) = fresh.quota.data.as_mut() {
            match provider {
                AccountProvider::Codex => {
                    let previous = old.quota.data.as_ref();
                    data.codex.retain(|quota| {
                        let Some(row) = quota_history::unique_row(
                            &old,
                            provider,
                            Some(quota.scope),
                            &quota.alias,
                        ) else {
                            return false;
                        };
                        matching.contains(&Slot::of(node, row))
                            && quota_history::codex_receipt_binding(row, quota).is_ok()
                            && previous
                                .is_some_and(|d| quota_history::unique_codex_receipt(d, quota))
                    });
                    if !same_roster {
                        data.codex_error = None;
                    }
                }
                AccountProvider::Agy => {
                    data.agy.retain(|quota| {
                        quota_history::unique_row(&old, provider, None, &quota.alias).is_some_and(
                            |row| {
                                matching.contains(&Slot::of(node, row))
                                    && quota_history::agy_receipt_matches(row, quota)
                            },
                        )
                    });
                    if !same_roster {
                        data.agy_error = None;
                    }
                }
            }
        }
        self.historical
            .retain(|slot| slot.node != node.id || slot.provider != key || matching.contains(slot));
        let invalidated = self.history.reconcile_provider(&fresh, provider);
        self.require_history_invalidation(invalidated);
        for (p, scope, alias) in self.history.restore_provider(&mut fresh, provider) {
            self.historical.insert(Slot {
                node: node.id.clone(),
                provider: provider_key(p),
                scope: match scope {
                    Some(AccountScope::Desktop) => 1,
                    Some(AccountScope::Headless) => 2,
                    None => 0,
                },
                alias,
            });
        }
        if let Some(error) = fresh.provider_error(provider) {
            self.report(format!(
                "{}账号状态未确认：{}",
                provider_label(provider),
                error.message
            ));
        }
        self.snapshots.insert(node.id.clone(), fresh);
        self.advance_provider_revision(&node.id, provider);
        self.confirm_saved_account_for(node, Some(provider));
    }

    fn mark_stale(&mut self, node: &ManagedNode, reason: &str) {
        // Preserve last displayed rows as unverified, never as a fresh/empty roster.
        if let Some(snapshot) = self.snapshots.get_mut(&node.id).filter(|s| &s.node == node) {
            snapshot.connectivity.state = DeviceState::AcctError;
            snapshot.connectivity.summary = Some(reason.to_owned());
            snapshot.status.ok = false;
            snapshot.status.error = Some(reason.to_owned());
            snapshot.accounts.ok = false;
            snapshot.accounts.error = Some(reason.to_owned());
            snapshot.quota.ok = false;
            snapshot.quota.error = Some(reason.to_owned());
            use acct_transport::fleet::{CallCertainty, CallStage};
            for evidence in [
                &mut snapshot.status.evidence,
                &mut snapshot.accounts.evidence,
                &mut snapshot.quota.evidence,
            ] {
                commands::derived_evidence(evidence, CallCertainty::Uncertain, CallStage::Boundary);
            }
        } else {
            self.snapshots.insert(
                node.id.clone(),
                NodeSnapshot::from_connectivity(
                    node,
                    DeviceConnectivity {
                        state: DeviceState::AcctError,
                        summary: Some(reason.to_owned()),
                        technical_details: None,
                    },
                ),
            );
        }
        self.save_queue.retain(|(n, _)| n != node);
        self.advance_snapshot_revision(&node.id);
        self.confirm_saved_accounts(node);
    }
    /// Consume the one fresh post-import roster without another device round trip.
    pub fn accept_confirmed_import_snapshot(
        &mut self,
        expected: &ManagedNode,
        fresh: Result<NodeSnapshot, String>,
    ) -> bool {
        if !expected.enabled || !self.node_matches(expected) {
            return false;
        }
        match fresh {
            Ok(snapshot) if snapshot.node == *expected => {
                self.accept_snapshot(snapshot);
                true
            }
            Ok(_) => {
                self.mark_stale(expected, "返回的设备配置与导入目标不符，请刷新状态。");
                false
            }
            Err(_) => {
                self.mark_stale(expected, "导入后未能核对账号名单，请刷新状态。");
                false
            }
        }
    }
    fn accept_snapshot(&mut self, mut fresh: NodeSnapshot) {
        let node = fresh.node.clone();
        let invalidated = self.history.reconcile_snapshot(&fresh);
        self.require_history_invalidation(invalidated);
        // The same alias may now refer to another grant or route. Never carry
        // an old read error, retry timestamp or rate limit to a different identity.
        let mut matching = BTreeSet::new();
        let mut same_host = false;
        if let Some(old) = self.snapshots.get(&node.id) {
            same_host = old.node == fresh.node && old.host.is_some() && old.host == fresh.host;
            if same_host {
                for row in quota_history::rows(&fresh) {
                    if quota_history::unique_row(old, row.provider, row.scope, &row.alias)
                        .is_some_and(|previous| stable_quota_row(previous, row))
                        && quota_history::unique_row(&fresh, row.provider, row.scope, &row.alias)
                            == Some(row)
                    {
                        matching.insert(Slot::of(&node, row));
                    }
                }
            }
        }
        self.quota_issues
            .retain(|key, _| key.node != node.id || matching.contains(key));
        self.quota_attempts
            .retain(|key, _| key.node != node.id || matching.contains(key));
        if !same_host {
            self.quota_rate_limit.retain(|(id, _), _| id != &node.id);
        }
        // Retain only same, freshly authenticated row identities on a status-only refresh.
        if let Some(old) = self.snapshots.get(&node.id) {
            if let Some(old_data) = old.quota.data.as_ref() {
                if quota_history::authoritative(&fresh)
                    && old.node == fresh.node
                    && old.host == fresh.host
                {
                    let mut retained = QuotaData::default();
                    for q in &old_data.codex {
                        let a = quota_history::unique_row(
                            old,
                            AccountProvider::Codex,
                            Some(q.scope),
                            &q.alias,
                        );
                        let b = quota_history::unique_row(
                            &fresh,
                            AccountProvider::Codex,
                            Some(q.scope),
                            &q.alias,
                        );
                        if a.zip(b)
                            .is_some_and(|(old, new)| stable_quota_row(old, new))
                            && a.is_some_and(|r| quota_history::codex_receipt_binding(r, q).is_ok())
                            && quota_history::unique_codex_receipt(old_data, q)
                        {
                            retained.codex.push(q.clone());
                        }
                    }
                    for q in &old_data.agy {
                        let a =
                            quota_history::unique_row(old, AccountProvider::Agy, None, &q.alias);
                        let b =
                            quota_history::unique_row(&fresh, AccountProvider::Agy, None, &q.alias);
                        if a.zip(b)
                            .is_some_and(|(old, new)| stable_quota_row(old, new))
                            && a.is_some_and(|r| quota_history::agy_receipt_matches(r, q))
                        {
                            retained.agy.push(q.clone());
                        }
                    }
                    // No verified Magpie credential identity is returned by this protocol.
                    // Keep same-device readings in memory if the gateway configuration is unchanged.
                    // The new revision makes these earlier observations historical in the workbench.
                    if let (Some(previous), Some(current)) =
                        (old.status.data.as_ref(), fresh.status.data.as_ref())
                    {
                        let magpie = &current.providers.magpie;
                        if previous.providers.magpie == *magpie
                            && magpie.configured == Some(true)
                            && magpie.error.is_none()
                        {
                            let configured = |url: &str| {
                                if magpie.gateways.is_empty() {
                                    magpie.gateway.as_deref() == Some(url)
                                } else {
                                    magpie.gateways.iter().any(|g| g.url == url)
                                }
                            };
                            let gateways = if old_data.magpie_gateways.is_empty() {
                                old_data.magpie.as_slice()
                            } else {
                                &old_data.magpie_gateways
                            };
                            retained.magpie_gateways = gateways
                                .iter()
                                .filter(|g| configured(&g.gateway))
                                .cloned()
                                .collect();
                            retained.magpie = retained.magpie_gateways.first().cloned();
                        }
                    }
                    if !retained.codex.is_empty()
                        || !retained.agy.is_empty()
                        || !retained.magpie_gateways.is_empty()
                    {
                        let newer = std::mem::take(&mut fresh.quota.evidence);
                        fresh.quota.evidence = old.quota.evidence.clone();
                        commands::merge_evidence(&mut fresh.quota.evidence, newer);
                        commands::derived_evidence(
                            &mut fresh.quota.evidence,
                            acct_transport::fleet::CallCertainty::NotRequested,
                            acct_transport::fleet::CallStage::Aggregate,
                        );
                        fresh.quota.data = Some(retained);
                        fresh.quota.ok = true;
                        fresh.quota.error = None;
                        fresh.quota.exit_code = None;
                    }
                }
            }
        }
        let mut prior = BTreeSet::new();
        if let Some(d) = fresh.quota.data.as_ref() {
            for r in quota_history::rows(&fresh) {
                let present = match r.provider {
                    AccountProvider::Codex => d
                        .codex
                        .iter()
                        .any(|q| q.alias == r.alias && Some(q.scope) == r.scope),
                    AccountProvider::Agy => d.agy.iter().any(|q| q.alias == r.alias),
                };
                let slot = Slot::of(&node, r);
                if present && self.historical.contains(&slot) {
                    prior.insert(slot);
                }
            }
        }
        self.historical.retain(|slot| slot.node != node.id);
        self.historical.extend(prior);
        for (p, scope, alias) in self.history.restore(&mut fresh) {
            self.historical.insert(Slot {
                node: node.id.clone(),
                provider: if p == AccountProvider::Codex { 0 } else { 1 },
                scope: match scope {
                    Some(AccountScope::Desktop) => 1,
                    Some(AccountScope::Headless) => 2,
                    None => 0,
                },
                alias,
            });
        }
        self.last_updated = Some(Utc::now().to_rfc3339());
        self.snapshots.insert(node.id.clone(), fresh);
        self.advance_snapshot_revision(&node.id);
        self.confirm_saved_accounts(&node);
    }
    fn confirm_saved_accounts(&mut self, node: &ManagedNode) {
        self.confirm_saved_account_for(node, None);
    }
    fn confirm_saved_account_for(&mut self, node: &ManagedNode, selected: Option<AccountProvider>) {
        for provider in [AccountProvider::Codex, AccountProvider::Agy] {
            if selected.is_some_and(|selected| selected != provider) {
                continue;
            }
            let key = provider_key(provider);
            let Some((expected, alias)) = self.save_confirmations.get(&key).cloned() else {
                continue;
            };
            if expected != *node {
                continue;
            }
            let scope = (provider == AccountProvider::Codex).then_some(AccountScope::Desktop);
            let observed = self
                .snapshots
                .get(&node.id)
                .and_then(|s| quota_history::unique_row(s, provider, scope, &alias));
            let confirmed = observed.is_some_and(|r| {
                r.active && r.login_save_state == Some(acct_protocol::LoginSaveState::Saved)
            });
            if confirmed {
                self.save_confirmations.remove(&key);
                self.set_save_status(provider, format!("已保存「{alias}」"));
                self.report(format!(
                    "{} 新登录已保存为「{alias}」。",
                    provider_label(provider)
                ));
            } else if self
                .snapshots
                .get(&node.id)
                .is_some_and(|s| quota_history::provider_ready(s, provider))
            {
                // The receipt confirms the original operation, not the state of a later login.
                self.save_confirmations.remove(&key);
                self.set_save_status(
                    provider,
                    format!("已收到「{alias}」的保存回执；当前登录另行核对"),
                );
            } else {
                let message = "保存回执已收到，名单尚未确认；请刷新状态";
                if self
                    .save_status
                    .get(&key)
                    .is_none_or(|(previous, _)| previous != message)
                {
                    self.report(format!("{} {message}", provider_label(provider)));
                }
                self.set_save_status(provider, message);
            }
        }
    }
    fn require_history_invalidation(&mut self, changed: bool) {
        if changed {
            self.history_required = true;
            self.history_dirty = true;
            self.wake();
        }
    }
    pub fn quota_history_ready(&self) -> bool {
        !self.history_required
            && !self.history_write_failed
            && self
                .history_write
                .as_ref()
                .is_none_or(|(_, required)| !*required)
    }
    pub fn history_needs_retry(&self) -> bool {
        self.history_write_failed
    }
    pub fn retry_history_write(&mut self) {
        if !self.history_write_failed {
            return;
        }
        self.history.clear();
        self.history_required = true;
        self.history_dirty = true;
        self.history_write_failed = false;
        self.history_retry_used = false;
        self.wake();
    }
    pub fn quota_issue(&self, node: &ManagedNode, row: &AccountEntry) -> Option<&str> {
        self.quota_issues
            .get(&Slot::of(node, row))
            .map(String::as_str)
    }
    /// A manually queried row contributes the same cooldown and failure UI as
    /// automatic polling without licensing any cache write.
    pub fn note_quota_result(
        &mut self,
        node: &ManagedNode,
        row: &AccountEntry,
        failure: Option<&str>,
    ) {
        if !self.node_matches(node)
            || self
                .snapshots
                .get(&node.id)
                .and_then(|s| quota_history::unique_row(s, row.provider, row.scope, &row.alias))
                != Some(row)
        {
            return;
        }
        let slot = Slot::of(node, row);
        self.quota_attempts.insert(slot.clone(), Instant::now());
        if let Some(reason) = failure {
            if limit_text(reason) {
                self.quota_rate_limit
                    .insert((node.id.clone(), slot.provider), Instant::now());
            }
            self.quota_issues
                .insert(slot, acct_transport::redact::redact_text(reason, &[]));
        } else {
            self.quota_issues.remove(&slot);
        }
    }
    fn history_failure(&mut self, required: bool, message: &str) {
        if required || self.history_required {
            // A failed invalidating write must not silently make old cached
            // readings eligible on the next process launch. Retry with an
            // empty cache; if even that fails, block install/normal exit and
            // expose a retry after the path/permissions are corrected.
            self.history.clear();
            self.history_required = true;
            if !self.history_retry_used {
                self.history_retry_used = true;
                self.history_dirty = true;
                self.wake();
            } else {
                self.history_write_failed = true;
                self.history_dirty = false;
                self.report(format!(
                    "无法清理旧额度历史，请检查数据目录后重试。退出和安装更新已暂缓：{message}"
                ));
            }
        } else {
            self.report(format!("额度历史未保存：{message}"));
        }
    }
    fn poll_history(&mut self) {
        let result = self
            .history_write
            .as_mut()
            .and_then(|(p, required)| p.poll().map(|r| (r, *required)));
        if let Some((result, required)) = result {
            self.history_write = None;
            match result {
                Ok(()) => {
                    if required && !self.history_required {
                        self.history_retry_used = false;
                        self.history_write_failed = false;
                    }
                }
                Err(e) => self.history_failure(required, &e),
            }
        }
    }
    fn manage_timer(&mut self, waker: Waker) {
        let enabled = self.preferences.auto_quota || self.preferences.auto_save_logins;
        if enabled && self.timer.is_none() {
            let stop = Arc::new(AtomicBool::new(false));
            let worker = stop.clone();
            if thread::Builder::new()
                .name("loginferry-timer".into())
                .spawn(move || {
                    while !worker.load(Ordering::Acquire) {
                        thread::sleep(Duration::from_secs(60));
                        if !worker.load(Ordering::Acquire) {
                            waker.wake();
                        }
                    }
                })
                .is_ok()
            {
                self.timer = Some(stop);
            }
        } else if !enabled {
            if let Some(stop) = self.timer.take() {
                stop.store(true, Ordering::Release);
            }
        }
    }
    fn poll_automation(&mut self) {
        if let Some(result) = self
            .save_release
            .as_mut()
            .and_then(|(_, job, _)| job.poll())
        {
            let (provider, _, manual) = self.save_release.take().expect("release job exists");
            match result {
                Ok(()) => {
                    self.save_uncertain.remove(&provider_key(provider));
                    if manual {
                        self.set_save_status(provider, "已解除暂停；可按需重新启用自动保存。");
                    }
                }
                Err(_) => {
                    self.save_uncertain.insert(provider_key(provider));
                    self.set_save_failure(
                        provider,
                        "自动保存保护记录无法安全更新；请核对设备后修复记录，勿重复执行。".into(),
                    );
                }
            }
        }
        if let Some(result) = self.save_job.as_mut().and_then(|j| j.pending.poll()) {
            let job = self.save_job.take().unwrap();
            self.finish_auto_save(&job.node, job.provider, result);
        }
        if let Some(result) = self.quota_job.as_mut().and_then(|j| j.pending.poll()) {
            let job = self.quota_job.take().unwrap();
            let slot = Slot::of(&job.node, &job.row);
            self.quota_attempts.insert(slot.clone(), Instant::now());
            if !self.node_matches(&job.node)
                || self.snapshots.get(&job.node.id).and_then(|s| {
                    quota_history::unique_row(s, job.row.provider, job.row.scope, &job.row.alias)
                }) != Some(&job.row)
            {
                if self.node_matches(&job.node)
                    && self
                        .snapshot(&job.node.id)
                        .is_some_and(|s| s.host != job.host)
                {
                    if let Ok(mut rejected) = result {
                        commands::reject_quota_context(&mut rejected);
                        if let Some(snapshot) = self.snapshots.get_mut(&job.node.id) {
                            commands::merge_evidence(
                                &mut snapshot.quota.evidence,
                                rejected.evidence,
                            );
                        }
                    }
                }
                return;
            }
            match result {
                Ok(out) => {
                    if rate_limited(&out) {
                        self.quota_rate_limit
                            .insert((job.node.id.clone(), slot.provider), Instant::now());
                    }
                    let changed = commands::quota_context_changed(job.host.as_ref(), &out.evidence)
                        || commands::quota_context_changed(
                            self.snapshot(&job.node.id).and_then(|s| s.host.as_ref()),
                            &out.evidence,
                        )
                        || self
                            .snapshot(&job.node.id)
                            .is_some_and(|s| s.host != job.host);
                    if changed {
                        let mut rejected = out;
                        commands::reject_quota_context(&mut rejected);
                        if let Some(s) = self.snapshots.get_mut(&job.node.id) {
                            commands::merge_evidence(&mut s.quota.evidence, rejected.evidence);
                        }
                        let reason = "设备身份或版本在额度查询时发生变化；请刷新后重试。";
                        self.quota_issues.insert(slot, reason.into());
                        self.report(reason);
                        self.refresh_node(&job.node.id);
                        return;
                    }
                    let evidence = out.evidence.clone();
                    if let Some(s) = self.snapshots.get_mut(&job.node.id) {
                        commands::merge_evidence(&mut s.quota.evidence, evidence);
                        commands::derived_evidence(
                            &mut s.quota.evidence,
                            acct_transport::fleet::CallCertainty::Uncertain,
                            acct_transport::fleet::CallStage::Aggregate,
                        );
                    }
                    match automatic_projection(out, &job.row) {
                        Ok(data) => {
                            self.record_quota(&job.node, &data);
                            if let Some(s) = self.snapshots.get_mut(&job.node.id) {
                                let mut merged = s.quota.data.take().unwrap_or_default();
                                merged.codex.retain(|q| {
                                    q.alias != job.row.alias
                                        || Some(q.scope) != job.row.scope
                                        || job.row.provider != AccountProvider::Codex
                                });
                                merged.agy.retain(|q| {
                                    q.alias != job.row.alias
                                        || job.row.provider != AccountProvider::Agy
                                });
                                merged.codex.extend(data.codex);
                                merged.agy.extend(data.agy);
                                // The merged row is derived; retain actual call
                                // evidence and do not fabricate a process exit.
                                s.quota.data = Some(merged);
                                s.quota.ok = true;
                                s.quota.error = None;
                                s.quota.exit_code = None;
                            }
                        }
                        Err(reason) => {
                            let sanitized = acct_transport::redact::redact_text(&reason, &[]);
                            self.quota_issues.insert(slot.clone(), sanitized.clone());
                            self.report(format!(
                                "「{}」自动查额未完成，保留上次读数：{sanitized}",
                                job.row.alias
                            ));
                        }
                    }
                }
                Err(e) => {
                    let sanitized = acct_transport::redact::redact_text(&e, &[]);
                    self.quota_issues.insert(slot, sanitized.clone());
                    self.report(format!(
                        "「{}」自动查额失败，保留上次读数：{sanitized}",
                        job.row.alias
                    ));
                }
            }
        }
    }
    fn finish_auto_save(
        &mut self,
        node: &ManagedNode,
        provider: AccountProvider,
        mut result: Result<commands::automation::AutoSaveOutcome, String>,
    ) {
        let key = provider_key(provider);
        let name = provider_label(provider);
        if !self.node_matches(node) {
            self.save_uncertain.insert(key);
            self.set_save_status(provider, "设备已变更；旧回执未采用");
            return;
        }
        let reservation = result.as_mut().ok().and_then(|out| out.reservation.take());
        match result {
            Ok(out)
                if out.result.ok
                    && out.result.exit_code == Some(0)
                    && out.failure_code.is_none() =>
            {
                match out.result.data {
                    Some(data)
                        if data.saved
                            && data.alias.as_ref().is_some_and(|a| !a.trim().is_empty()) =>
                    {
                        self.save_errors.remove(&key);
                        self.save_confirmations
                            .insert(key, (node.clone(), data.alias.unwrap()));
                        self.set_save_status(provider, "已收到保存回执");
                        self.refresh_queue.insert(node.id.clone());
                    }
                    Some(data) if !data.saved && data.alias.is_none() => {
                        self.save_errors.remove(&key);
                        self.set_save_status(provider, "已检查，本次未保存新登录");
                        // A no-new-alias receipt may still mean that a known login was updated.
                        self.refresh_queue.insert(node.id.clone());
                    }
                    _ => {
                        self.save_uncertain.insert(key);
                        self.refresh_queue.insert(node.id.clone());
                        self.set_save_failure(
                            provider,
                            format!("{name} 保存回执无效，可能已执行。请重新读取，勿重复操作。"),
                        );
                    }
                }
            }
            Ok(out) => {
                use acct_transport::fleet::CallCertainty;
                let uncertain = out
                    .result
                    .evidence
                    .last()
                    .is_none_or(|e| e.certainty != CallCertainty::NotDispatched);
                if uncertain {
                    self.save_uncertain.insert(key);
                    self.refresh_queue.insert(node.id.clone());
                    self.set_save_failure(
                        provider,
                        format!("{name} {}", commands::call_failure(&out.result)),
                    );
                } else {
                    self.set_save_failure(provider, save_failure_text(name, out.failure_code));
                }
            }
            Err(_) => {
                self.save_uncertain.insert(key);
                self.refresh_queue.insert(node.id.clone());
                self.set_save_failure(
                    provider,
                    format!("{name} 自动保存结果未确认，可能已执行。请重新读取，暂停后台重试。"),
                );
            }
        }
        if let Some(reservation) = reservation {
            match self.spawn(None, move || {
                commands::automation::clear_confirmed_save_pending(reservation)
            }) {
                Ok(job) => self.save_release = Some((provider, job, false)),
                Err(_) => {
                    self.save_uncertain.insert(key);
                    self.set_save_failure(
                        provider,
                        "回执已收到，但保护记录未解除。请核对后手动解除暂停。".into(),
                    );
                }
            }
        }
    }
    fn set_save_failure(&mut self, provider: AccountProvider, detail: String) {
        let key = provider_key(provider);
        if self.save_errors.get(&key) != Some(&detail) {
            self.report(detail.clone());
            self.save_errors.insert(key, detail.clone());
        }
        self.set_save_status(provider, detail);
    }
    fn prepare_auto_save(&mut self) {
        if !self.preferences.auto_save_logins {
            self.save_queue.clear();
            return;
        }
        if !self.save_guard_loaded
            || self.save_release.is_some()
            || !self.foreground
            || !self.save_due
            || self.save_job.is_some()
            || !self.save_queue.is_empty()
        {
            return;
        }
        self.save_due = false;
        let Some(node) = self
            .nodes
            .iter()
            .find(|n| n.enabled && n.target == NodeTarget::Local)
            .cloned()
        else {
            for p in [AccountProvider::Codex, AccountProvider::Agy] {
                self.set_save_status(p, "已跳过：没有启用的本机设备");
            }
            return;
        };
        for p in [AccountProvider::Codex, AccountProvider::Agy] {
            if self.save_confirmations.contains_key(&provider_key(p))
                || self.save_uncertain.contains(&provider_key(p))
            {
                continue;
            }
            if self.auto_save_ready(&node, p) {
                self.save_queue.push((node.clone(), p));
            } else {
                self.set_save_status(p, self.auto_save_skip_reason(&node, p));
            }
        }
    }
    fn auto_save_skip_reason(&self, node: &ManagedNode, provider: AccountProvider) -> String {
        if let Some(status) = self
            .snapshots
            .get(&node.id)
            .filter(|s| s.node == *node && s.status.ok)
            .and_then(|s| s.status.data.as_ref())
        {
            if status.independent_providers.as_ref().is_none_or(|e| {
                e.provider(provider).recovery.shared_state() != acct_protocol::RecoveryState::Clear
            }) {
                return "已跳过：上次账号切换尚未完成，请先恢复。".into();
            }
            if provider == AccountProvider::Agy {
                if let Some(error) = &status.providers.agy.error {
                    let code = match error.code.as_str() {
                        "AGY_CREDENTIAL_SESSION_UNAVAILABLE" => {
                            Some("credential_session_unavailable")
                        }
                        "CREDENTIAL_INVALID" => Some("credential_invalid"),
                        "PREFLIGHT_BLOCKED" => Some("preflight_blocked"),
                        _ => None,
                    };
                    if code.is_some() {
                        return format!("已跳过：{}", save_failure_text("AGY", code));
                    }
                }
            }
        }
        "已跳过：登录或设备状态未确认，请先体检".into()
    }
    fn auto_save_ready(&self, node: &ManagedNode, provider: AccountProvider) -> bool {
        self.save_guard_loaded
            && self.save_release.is_none()
            && !self.save_uncertain.contains(&provider_key(provider))
            && self.node_matches(node)
            && node.enabled
            && node.target == NodeTarget::Local
            && self
                .snapshots
                .get(&node.id)
                .is_some_and(|s| s.node == *node && quota_history::provider_ready(s, provider))
    }
    fn launch_automation(&mut self) {
        // Capturing a verified new local grant does not evict or persist quota history.
        // It keeps its own provider readiness, local target and operation lock gates.
        self.prepare_auto_save();
        if self.preferences.auto_save_logins && self.foreground && self.save_job.is_none() {
            if let Some((node, provider)) = self.save_queue.first().cloned() {
                if !self.auto_save_ready(&node, provider) {
                    self.save_queue.remove(0);
                    self.set_save_status(provider, self.auto_save_skip_reason(&node, provider));
                    self.wake();
                    return;
                }
                let expected = node.clone();
                let host = self.snapshot(&node.id).and_then(|s| s.host.clone());
                if let Ok(pending) = self.spawn(Some(&node.id), move || {
                    commands::automation::account_save_if_new(expected, provider, host)
                }) {
                    self.save_queue.remove(0);
                    self.save_job = Some(SaveJob {
                        node,
                        provider,
                        pending,
                    });
                }
            }
        }
        if !self.quota_history_ready()
            || !self.preferences.auto_quota
            || self.quota_job.is_some()
            || self.save_job.is_some()
        {
            return;
        }
        // Shared AGY usage is not proven safe; the core refuses ambient calls.
        // Keep previous readings without repeatedly launching a blocked query.
        for node in self.nodes.iter().filter(|n| n.enabled) {
            if let Some(snap) = self.snapshots.get(&node.id) {
                for row in quota_history::rows(snap).iter().filter(|r| {
                    r.provider == AccountProvider::Agy
                        && r.active
                        && !project_billing(r, snap.quota.data.as_ref())
                        && quota_history::unique_row(snap, r.provider, r.scope, &r.alias)
                            == Some(*r)
                }) {
                    self.quota_issues
                        .insert(Slot::of(node, row), AGY_SHARED_UNSAFE.into());
                }
            }
        }
        let period = Duration::from_secs(u64::from(self.preferences.quota_interval_mins) * 60);
        let candidate = self
            .nodes
            .iter()
            .filter(|n| n.enabled && !self.busy(Some(&n.id)))
            .find_map(|node| {
                let snap = self.snapshots.get(&node.id)?;
                quota_history::rows(snap)
                    .iter()
                    .filter(|row| {
                        row.quota_identity
                            .as_deref()
                            .is_some_and(|id| !id.trim().is_empty())
                            && row.reauth_pending != Some(true)
                            && !project_billing(row, snap.quota.data.as_ref())
                            && !(row.provider == AccountProvider::Agy && row.active)
                    })
                    .find(|row| {
                        if quota_history::unique_row(snap, row.provider, row.scope, &row.alias)
                            .is_none()
                        {
                            return false;
                        }
                        let slot = Slot::of(node, row);
                        if self
                            .quota_rate_limit
                            .get(&(node.id.clone(), slot.provider))
                            .is_some_and(|t| t.elapsed() < period.max(Duration::from_secs(3600)))
                        {
                            return false;
                        }
                        if self
                            .quota_attempts
                            .get(&slot)
                            .is_some_and(|t| t.elapsed() < period)
                        {
                            return false;
                        }
                        let time = snap
                            .quota
                            .data
                            .as_ref()
                            .and_then(|d| match row.provider {
                                AccountProvider::Codex => d
                                    .codex
                                    .iter()
                                    .find(|q| {
                                        q.alias == row.alias
                                            && Some(q.scope) == row.scope
                                            && q.error.is_none()
                                            && q.quota_identity == row.quota_identity
                                    })
                                    .and_then(|q| q.snapshot_at.as_deref()),
                                AccountProvider::Agy => d
                                    .agy
                                    .iter()
                                    .find(|q| {
                                        q.error.is_none()
                                            && quota_history::agy_receipt_matches(row, q)
                                    })
                                    .and_then(|q| q.snapshot_at.as_deref()),
                            })
                            .and_then(|v| DateTime::parse_from_rfc3339(v).ok());
                        !time.is_some_and(|t| {
                            (Utc::now() - t.with_timezone(&Utc))
                                .to_std()
                                .is_ok_and(|age| age < period)
                        })
                    })
                    .map(|row| (node.clone(), row.clone()))
            });
        if let Some((node, row)) = candidate {
            let expected = node.clone();
            let query = match row.provider {
                AccountProvider::Codex => {
                    let Some(scope) = row.scope else {
                        return;
                    };
                    commands::QuotaQuery::Codex {
                        alias: row.alias.clone(),
                        scope,
                    }
                }
                AccountProvider::Agy => commands::QuotaQuery::Agy {
                    alias: row.alias.clone(),
                },
            };
            if let Ok(pending) = self.spawn(Some(&node.id), move || {
                commands::query_quota(expected, query)
            }) {
                let host = self.snapshot(&node.id).and_then(|s| s.host.clone());
                self.quota_job = Some(QuotaJob {
                    node,
                    host,
                    row,
                    pending,
                });
            }
        }
    }
    fn seed_demo(&mut self) {
        let local = ManagedNode::new("demo-local", "本机 · Windows", NodeTarget::Local);
        let mut wsl = ManagedNode::new(
            "demo-wsl",
            "开发环境 · WSL",
            NodeTarget::Wsl {
                distribution: "DemoLinux".into(),
                user: None,
            },
        );
        wsl.os_hint = Some("linux".into());
        let ssh = ManagedNode::new(
            "demo-remote",
            "远端服务器",
            NodeTarget::Ssh {
                host: "demo.invalid".into(),
                user: Some("demo".into()),
            },
        );
        let missing = ManagedNode::new(
            "demo-missing",
            "待配置设备",
            NodeTarget::Ssh {
                host: "missing.invalid".into(),
                user: None,
            },
        );
        self.nodes = vec![local, wsl, ssh, missing];
        self.snapshots = self
            .nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.id.clone(), demo_snapshot(n, i)))
            .collect();
        self.last_updated = Some(Utc::now().to_rfc3339());
        self.notice = Some("隔离演示 · 使用合成设备与账号，不访问真实凭据。".into());
    }
}
impl Drop for Model {
    fn drop(&mut self) {
        if let Some(stop) = self.timer.take() {
            stop.store(true, Ordering::Release);
        }
    }
}
fn stable_quota_row(left: &AccountEntry, right: &AccountEntry) -> bool {
    let mut left = left.clone();
    let mut right = right.clone();
    left.login_save_binding = None;
    right.login_save_binding = None;
    left.project_name = None;
    right.project_name = None;
    left == right
}

fn provider_key(provider: AccountProvider) -> u8 {
    if provider == AccountProvider::Codex {
        0
    } else {
        1
    }
}
fn provider_label(provider: AccountProvider) -> &'static str {
    if provider == AccountProvider::Codex {
        "Codex"
    } else {
        "AGY"
    }
}
pub(crate) fn project_billing(row: &AccountEntry, data: Option<&QuotaData>) -> bool {
    if row.provider != AccountProvider::Agy {
        return false;
    }
    if quota_history::project_account(row) {
        return true;
    }
    let Some(data) = data.filter(|d| d.agy_error.is_none()) else {
        return false;
    };
    let mut matching = data.agy.iter().filter(|q| q.alias == row.alias);
    let Some(q) = matching.next() else {
        return false;
    };
    matching.next().is_none()
        && q.source == AgyQuotaSource::ProjectBilling
        && q.error.is_none()
        && quota_history::agy_receipt_matches(row, q)
}
pub(crate) const AGY_QUOTA_PREFLIGHT: &str = "当前 AGY 凭据环境无法安全查询额度，请先体检";
pub(crate) const AGY_SHARED_UNSAFE: &str = "AGY 共用登录查额暂不安全；保留上次可信读数。可在原生客户端查看额度，或使用独立授权的隔离账号。";
pub(crate) fn shared_login_quota_unsafe(e: &acct_protocol::ErrorInfo) -> bool {
    preflight_error(&e.code)
        && e.details
            .as_ref()
            .and_then(|d| d.get("reason"))
            .and_then(|v| v.as_str())
            == Some("shared_login_quota_unsafe")
}
fn save_failure_text(name: &str, code: Option<&str>) -> String {
    match code{
        Some("credential_session_unavailable")=>"当前 Windows 会话无法访问 AGY 凭据管理器（1312）。请使用已配置的纯文件模式或交互式桌面会话。".into(),
        Some("credential_invalid")=>format!("当前 {name} 凭据无效或格式无法识别，请核对登录状态。"),
        Some("recovery_required")=>format!("上次 {name} 切换尚未完成，请先核对待恢复事务。"),
        Some("preflight_blocked")=>format!("当前 {name} 凭据状态未通过检查，请打开设备运维 → 恢复与体检，核对登录状态。"),
        Some("unsupported")=>format!("本机 acct 不支持自动保存 {name} 登录，请更新 acct。"),
        Some("invalid_target"|"unavailable")=>format!("未能调用本机 acct 自动保存 {name} 登录，请检查设备设置与程序路径。"),
        Some("io_failed")=>format!("自动保存 {name} 登录时读写失败，请检查账号目录访问权限后再试。"),
        Some("receipt_invalid")=>format!("未收到 {name} 自动保存回执，请刷新账号列表后确认结果。"),
        Some("operation_failed")=>format!("{name} 自动保存未完成，请核对设备体检和最近操作记录。"),
        _=>format!("未能确认 {name} 自动保存结果，请刷新设备状态，核对账号列表和最近操作记录。"),
    }
}
fn limit_text(s: &str) -> bool {
    let s = s.to_ascii_lowercase();
    s.contains("429")
        || s.contains("rate limit")
        || s.contains("rate_limit")
        || s.contains("rate-limit")
        || s.contains("too many requests")
        || s.contains("请求过于频繁")
}
fn rate_limited(out: &NodeCallOutcome<QuotaData>) -> bool {
    let err = |e: &acct_protocol::ErrorInfo| limit_text(&e.code) || limit_text(&e.message);
    out.error.as_deref().is_some_and(limit_text)
        || out.data.as_ref().is_some_and(|d| {
            d.codex_error.as_ref().is_some_and(err)
                || d.agy_error.as_ref().is_some_and(err)
                || d.codex.iter().any(|q| q.error.as_ref().is_some_and(err))
                || d.agy.iter().any(|q| q.error.as_ref().is_some_and(err))
        })
}
pub(crate) fn preflight_error(raw: &str) -> bool {
    raw.split(':').next() == Some("PREFLIGHT_BLOCKED")
}
fn automatic_projection(
    out: NodeCallOutcome<QuotaData>,
    row: &AccountEntry,
) -> Result<QuotaData, String> {
    // Unlike an explicitly scoped manual batch, there is no per-row success
    // receipt on a failed single-call envelope. Never persist it as live quota.
    if !out.ok || out.exit_code.is_some_and(|code| code != 0) {
        if row.provider == AccountProvider::Agy
            && out.data.as_ref().is_some_and(|d| {
                d.agy_error.as_ref().is_some_and(shared_login_quota_unsafe)
                    || d.agy
                        .iter()
                        .any(|q| q.error.as_ref().is_some_and(shared_login_quota_unsafe))
            })
        {
            return Err(AGY_SHARED_UNSAFE.into());
        }
        if row.provider == AccountProvider::Agy
            && (out.error.as_deref().is_some_and(preflight_error)
                || out.data.as_ref().is_some_and(|d| {
                    d.agy_error
                        .as_ref()
                        .is_some_and(|e| preflight_error(&e.code))
                        || d.agy
                            .iter()
                            .any(|q| q.error.as_ref().is_some_and(|e| preflight_error(&e.code)))
                }))
        {
            return Err(AGY_QUOTA_PREFLIGHT.into());
        }
        return Err(out.error.unwrap_or_else(|| "设备未确认本次查额成功".into()));
    }
    let mut data = out.data.ok_or_else(|| "设备未返回可用额度".to_owned())?;
    let numeric = |w: &Option<QuotaWindow>| {
        w.as_ref().is_some_and(|v| {
            v.remaining_pct.is_finite() && (0.0..=100.0).contains(&v.remaining_pct)
        })
    };
    if row
        .quota_identity
        .as_deref()
        .is_none_or(|id| id.trim().is_empty())
        || row.reauth_pending == Some(true)
    {
        return Err("未能确认本次查额的账号身份".into());
    }
    match row.provider {
        AccountProvider::Codex => {
            if let Some(e) = data.codex_error {
                return Err(e.code);
            }
            data.agy.clear();
            data.agy_error = None;
            if data.codex.len() != 1 {
                return Err("Codex 回执数量不匹配".into());
            }
            let q = &data.codex[0];
            quota_history::codex_receipt_binding(row, q).map_err(str::to_owned)?;
            if q.error.is_some()
                || !matches!(
                    q.source,
                    CodexQuotaSource::LiveRpc | CodexQuotaSource::LiveHttp
                )
                || (q.rate_limit_reset_credits.is_none()
                    && ![&q.windows.five_hour, &q.windows.seven_day]
                        .into_iter()
                        .any(numeric))
            {
                return Err("Codex 回执来源或额度无效".into());
            }
        }
        AccountProvider::Agy => {
            if let Some(e) = data.agy_error {
                return Err(if shared_login_quota_unsafe(&e) {
                    AGY_SHARED_UNSAFE.into()
                } else if preflight_error(&e.code) {
                    AGY_QUOTA_PREFLIGHT.into()
                } else {
                    e.code
                });
            }
            data.codex.clear();
            data.codex_error = None;
            if data.agy.len() != 1 {
                return Err("AGY 回执数量不匹配".into());
            }
            let q = &data.agy[0];
            if q.error.as_ref().is_some_and(shared_login_quota_unsafe) {
                return Err(AGY_SHARED_UNSAFE.into());
            }
            if q.error.as_ref().is_some_and(|e| preflight_error(&e.code)) {
                return Err(AGY_QUOTA_PREFLIGHT.into());
            }
            if !quota_history::agy_receipt_matches(row, q)
                || q.error.is_some()
                || (q.source != AgyQuotaSource::ProjectBilling
                    && (quota_history::project_account(row)
                        || ![
                            &q.buckets.gemini_5h,
                            &q.buckets.gemini_weekly,
                            &q.buckets.third_party_5h,
                            &q.buckets.third_party_weekly,
                        ]
                        .into_iter()
                        .any(numeric)))
            {
                return Err("AGY 回执身份、来源或额度无效".into());
            }
        }
    }
    data.magpie = None;
    data.magpie_gateways.clear();
    Ok(data)
}
fn success<T>(data: T) -> NodeCallOutcome<T> {
    NodeCallOutcome {
        evidence: Vec::new(),
        ok: true,
        data: Some(data),
        error: None,
        exit_code: Some(0),
    }
}
pub(crate) fn synthetic_independent_evidence() -> acct_protocol::IndependentProviderEvidence {
    use acct_protocol::{
        IndependentProviderEvidence, ProviderOverviewEvidence, ReadKnowledge, RecoveryAdvice,
        RecoveryInspection, RecoveryReason, RecoveryScope, RecoverySource, RecoverySourceKind,
        RecoveryState,
    };
    let one = |provider| {
        let mut kinds = vec![
            (
                RecoverySourceKind::TransactionJournal,
                RecoveryScope::Shared,
            ),
            (RecoverySourceKind::NativeFence, RecoveryScope::Shared),
        ];
        if provider == AccountProvider::Agy {
            kinds.extend([
                (RecoverySourceKind::IsolatedRun, RecoveryScope::Isolated),
                (RecoverySourceKind::IsolatedHandoff, RecoveryScope::Isolated),
            ]);
        }
        ProviderOverviewEvidence {
            roster: ReadKnowledge::Known,
            roster_problem: None,
            processes: ReadKnowledge::Known,
            process_problem: None,
            recovery: RecoveryInspection {
                provider,
                review_binding: None,
                sources: kinds
                    .into_iter()
                    .map(|(kind, scope)| RecoverySource {
                        kind,
                        scope,
                        state: RecoveryState::Clear,
                        reason: RecoveryReason::Absent,
                        advice: RecoveryAdvice::None,
                        marker_count: Some(0),
                    })
                    .collect(),
            },
        }
    };
    IndependentProviderEvidence {
        version: 1,
        codex: one(AccountProvider::Codex),
        agy: one(AccountProvider::Agy),
        magpie: ReadKnowledge::Known,
    }
}
fn demo_snapshot(node: &ManagedNode, i: usize) -> NodeSnapshot {
    let state = if i == 3 {
        DeviceState::MissingAcct
    } else {
        DeviceState::Ready
    };
    let mut snap = NodeSnapshot::from_connectivity(
        node,
        DeviceConnectivity {
            state,
            summary: if i == 3 {
                Some("尚未安装 acct CLI".into())
            } else {
                None
            },
            technical_details: None,
        },
    );
    if i == 3 {
        return snap;
    }
    let mut accounts = vec![];
    let mut quota = QuotaData::default();
    let window = |p: f64| {
        Some(QuotaWindow {
            remaining_pct: p,
            reset_at: Some((Utc::now() + chrono::Duration::hours(3)).to_rfc3339()),
            reset_in_secs: None,
        })
    };
    for (idx, (provider, scope, alias)) in [
        (
            AccountProvider::Codex,
            Some(AccountScope::Desktop),
            "primary",
        ),
        (
            AccountProvider::Codex,
            Some(AccountScope::Desktop),
            "backup",
        ),
        (
            AccountProvider::Codex,
            Some(AccountScope::Headless),
            "remote",
        ),
        (AccountProvider::Agy, None, "gemini"),
        (AccountProvider::Agy, None, "research"),
    ]
    .into_iter()
    .enumerate()
    {
        let identity = format!("{:064x}", i * 100 + idx + 1);
        let row = AccountEntry {
            provider,
            alias: alias.into(),
            login_save_binding: (idx == 0 || idx == 3).then(|| format!("{:064x}", i * 10 + idx)),
            login_save_state: (idx == 0 || idx == 3)
                .then_some(acct_protocol::LoginSaveState::Saved),
            quota_identity: Some(identity.clone()),
            reauth_identity: Some(identity.clone()),
            reauth_pending: None,
            scope,
            codex_home: scope.map(|_| format!("demo/{alias}")),
            email: Some(format!("{alias}@example.test")),
            active: idx == 0 || idx == 3,
            auth_method: (provider == AccountProvider::Agy).then(|| "oauth".into()),
            project_id: None,
            project_name: None,
            location: None,
            user_tier: None,
        };
        match provider {
            AccountProvider::Codex => quota.codex.push(CodexQuotaEntry {
                alias: alias.into(),
                quota_identity: Some(identity),
                scope: scope.unwrap(),
                codex_home: format!("demo/{alias}"),
                email: row.email.clone(),
                plan: Some("Pro".into()),
                source: CodexQuotaSource::LiveRpc,
                snapshot_at: Some(Utc::now().to_rfc3339()),
                ordinary_usage_allowed: Some(true),
                rate_limit_reset_credits: None,
                windows: acct_protocol::CodexQuotaWindows {
                    five_hour: window(91.0 - (idx * 18 + i * 7) as f64),
                    seven_day: window(63.0 - (idx * 12) as f64),
                },
                fallback_reason: None,
                error: None,
            }),
            AccountProvider::Agy => quota.agy.push(AgyQuotaEntry {
                alias: alias.into(),
                quota_identity: Some(identity),
                active: row.active,
                source: AgyQuotaSource::AgyUsageCli,
                agy_version: Some("demo".into()),
                snapshot_at: Some(Utc::now().to_rfc3339()),
                buckets: acct_protocol::AgyQuotaBuckets {
                    gemini_5h: window(82.0),
                    gemini_weekly: window(67.0),
                    third_party_5h: window(32.0),
                    third_party_weekly: window(12.0),
                },
                error: None,
                auth_method: row.auth_method.clone(),
                project_id: None,
                location: None,
                user_tier: None,
                billing_note: None,
            }),
        }
        accounts.push(row);
    }
    let mut status = StatusData {
        cli_version: Some(env!("CARGO_PKG_VERSION").into()),
        independent_providers: Some(synthetic_independent_evidence()),
        accounts: Some(accounts.clone()),
        ..StatusData::default()
    };
    status.providers.codex.active = Some("primary".into());
    status.providers.codex.headless_slots = accounts
        .iter()
        .filter(|row| row.scope == Some(AccountScope::Headless))
        .filter_map(|row| {
            row.codex_home
                .as_ref()
                .map(|home| acct_protocol::HeadlessSlot {
                    alias: row.alias.clone(),
                    codex_home: home.clone(),
                })
        })
        .collect();
    status.providers.agy.active = Some("gemini".into());
    status.providers.magpie.configured = Some(false);
    let names = if i == 0 {
        vec!["codex", "agy", "antigravity-desktop", "language_server"]
    } else {
        vec!["codex", "agy", "antigravity-cli-daemon.service"]
    };
    status.processes = names
        .into_iter()
        .map(|name| acct_protocol::ProcessHealth {
            name: name.into(),
            running: false,
            pids: vec![],
        })
        .collect();
    snap.host = Some(HostInfo {
        evidence: None,
        hostname: format!("synthetic-{i}"),
        os: if i == 0 { "windows" } else { "linux" }.into(),
        arch: "x86_64".into(),
    });
    debug_assert!(acct_protocol::valid_independent_overview(&status));
    snap.status = success(status);
    snap.accounts = success(AccountsData::List(AccountsListData { accounts }));
    snap.quota = success(quota);
    // Only this explicitly synthetic demo owns known rows at construction.
    // Real connectivity-only snapshots must stay unknown until their provider
    // response arrives. Do not fabricate an Actual transport receipt.
    let demo_read = ProviderReadState {
        checked_at: Some(Utc::now().to_rfc3339()),
        error: None,
        evidence: Vec::new(),
    };
    snap.codex_read = demo_read.clone();
    snap.agy_read = demo_read;
    snap
}

/// A test-only counterpart to the actual response evidence accepted by the
/// transport. Ordinary demo snapshots intentionally do not manufacture this.
#[cfg(test)]
pub(crate) fn fixture_actual_call(
    host: &HostInfo,
    command: &str,
    error: Option<acct_protocol::ErrorInfo>,
) -> acct_transport::fleet::CallEvidence {
    use acct_transport::fleet::{CallCertainty, CallEvidence, CallSource, CallStage};
    let at = Utc::now().to_rfc3339();
    CallEvidence {
        source: CallSource::Actual,
        certainty: if error.is_none() {
            CallCertainty::ConfirmedSuccess
        } else {
            CallCertainty::ConfirmedFailure
        },
        stage: CallStage::Response,
        command: Some(command.into()),
        host: Some(host.clone()),
        generated_at: Some(at.clone()),
        received_at: Some(at),
        exit_code: Some(if error.is_none() { 0 } else { 3 }),
        error,
        warnings: Vec::new(),
    }
}

#[cfg(test)]
pub(crate) fn fixture_scoped_baseline(snapshot: &mut NodeSnapshot) {
    let status = snapshot
        .status
        .data
        .as_ref()
        .expect("synthetic full baseline");
    assert!(acct_protocol::valid_independent_overview(status));
    let host = snapshot.host.as_mut().expect("synthetic host");
    host.evidence = Some(acct_protocol::HostEvidence {
        acct_version: status.cli_version.clone().unwrap(),
        instance_context: Some("a".repeat(64)),
        principal_context: Some("b".repeat(64)),
    });
    snapshot.status.evidence = vec![fixture_actual_call(
        host,
        "status independent overview",
        None,
    )];
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gates_are_exclusive_and_guard_survives_dropped_receiver() {
        let gate = Arc::new(Mutex::new(Gate::default()));
        let permit = acquire(&gate, Some("one")).unwrap();
        assert!(acquire(&gate, Some("one")).is_err());
        assert!(acquire(&gate, None).is_err());
        let other = acquire(&gate, Some("two")).unwrap();
        drop(other);
        drop(permit);
        let (allow_tx, allow_rx) = mpsc::channel();
        let p = acquire(&gate, Some("one")).unwrap();
        let job = start_worker(Some(p), None, move || {
            allow_rx.recv().unwrap();
            Ok(1)
        })
        .unwrap();
        drop(job);
        assert!(acquire(&gate, Some("one")).is_err());
        allow_tx.send(()).unwrap();
        for _ in 0..100 {
            if acquire(&gate, None).is_ok() {
                return;
            }
            thread::sleep(Duration::from_millis(2));
        }
        panic!("worker did not release permit");
    }
    #[test]
    fn demo_never_invokes_a_production_worker() {
        let model = Model::new(true);
        assert_eq!(model.nodes.len(), 4);
        assert!(model
            .spawn(None, || -> Result<(), String> {
                panic!("must never execute")
            })
            .is_err());
        assert!(model
            .spawn_background(|| -> Result<(), String> { panic!("must never execute") })
            .is_err());
    }
    #[test]
    fn demo_roster_is_known_only_for_ready_synthetic_nodes_without_actual_transport_proof() {
        let model = Model::new(true);
        for node in &model.nodes {
            let snapshot = model.snapshot(&node.id).unwrap();
            if snapshot.connectivity.state != DeviceState::Ready {
                assert!(snapshot.provider_error(AccountProvider::Codex).is_some());
                assert!(snapshot.provider_error(AccountProvider::Agy).is_some());
                continue;
            }
            let status = snapshot.status.data.as_ref().unwrap();
            assert!(acct_protocol::valid_independent_overview(status));
            assert_eq!(
                status.accounts.as_deref().unwrap(),
                quota_history::rows(snapshot),
            );
            let entry = status.providers.codex.headless_slots.first().unwrap();
            assert_eq!(entry.alias, "remote");
            for provider in [AccountProvider::Codex, AccountProvider::Agy] {
                assert!(quota_history::provider_ready(snapshot, provider));
                assert!(snapshot.provider_read(provider).checked_at.is_some());
                assert!(snapshot.provider_read(provider).evidence.is_empty());
            }
            assert!(snapshot.host.as_ref().unwrap().evidence.is_none());
            assert!(snapshot.status.evidence.is_empty());
        }
    }

    #[test]
    fn history_contains_numeric_values_only_and_does_not_cross_identity() {
        let model = Model::new(true);
        let n = &model.nodes[0];
        let snap = model.snapshot(&n.id).unwrap();
        let mut history = History::default();
        let mut with_cards = snap.quota.data.clone().unwrap();
        let card = &mut with_cards.codex[0];
        let verified_alias = card.alias.clone();
        card.rate_limit_reset_credits = serde_json::from_value(serde_json::json!({
            "available_count": 2, "credits": [{"name":"PRIVATE-CARD-TITLE","description":"PRIVATE-CARD-DESC","expires_at":null}]
        })).unwrap();
        assert!(history.record(snap, &with_cards));
        let encoded = history.encode();
        let text = String::from_utf8(encoded.clone()).unwrap();
        for forbidden in [
            "@example.test",
            "primary",
            "demo-identity",
            "PRIVATE-CARD-TITLE",
            "PRIVATE-CARD-DESC",
            "synthetic-0",
            "demo-local",
        ] {
            assert!(!text.contains(forbidden));
        }
        let decoded = History::decode(Some(&encoded));
        let mut changed = snap.clone();
        changed.quota = NodeCallOutcome::failure("not requested");
        assert!(!decoded.restore(&mut changed).is_empty());
        let restored = changed
            .quota
            .data
            .as_ref()
            .unwrap()
            .codex
            .iter()
            .find(|r| r.alias == verified_alias)
            .unwrap()
            .rate_limit_reset_credits
            .as_ref()
            .unwrap();
        assert_eq!(restored.available_count, 2);
        assert!(restored.credits.is_none() && restored.details_error.is_none());
        if let Some(AccountsData::List(list)) = changed.accounts.data.as_mut() {
            list.accounts[0].quota_identity = Some("different".into());
        }
        changed.quota = NodeCallOutcome::failure("not requested");
        assert!(!decoded
            .restore(&mut changed)
            .iter()
            .any(|(_, _, alias)| alias == "primary"));
    }

    #[test]
    fn failed_refresh_keeps_old_rows_but_blocks_authoritative_operations() {
        let mut m = Model::new(true);
        let node = m.nodes[0].clone();
        let old = m.snapshot(&node.id).unwrap().accounts.data.clone();
        m.mark_stale(&node, "fixture failure");
        let s = m.snapshot(&node.id).unwrap();
        assert_eq!(s.accounts.data, old);
        assert!(!s.accounts.ok && !s.status.ok && !s.quota.ok);
        assert!(!quota_history::provider_ready(s, AccountProvider::Codex));
        assert!(quota_history::unique_row(
            s,
            AccountProvider::Codex,
            Some(AccountScope::Desktop),
            "primary"
        )
        .is_none());
        m.accept_snapshot(demo_snapshot(&node, 0));
        assert!(quota_history::provider_ready(
            m.snapshot(&node.id).unwrap(),
            AccountProvider::Codex
        ));
    }

    // A real transport call against a synthetic provider-only endpoint, not a
    // duplicate embedded overview roster. No external commands are invoked.
    struct ScopedProviderMock {
        node: ManagedNode,
        host: HostInfo,
        rows: Vec<AccountEntry>,
        calls: Mutex<usize>,
        fail: bool,
    }
    impl acct_transport::Transport for ScopedProviderMock {
        fn exec(
            &self,
            target: &acct_transport::NodeTarget,
            request: &acct_transport::ExecRequest,
        ) -> Result<acct_transport::ExecOutput, acct_transport::TransportError> {
            assert_eq!(target, &self.node.target);
            assert_eq!(
                request.args,
                ["--json", "accounts", "list", "agy", "--disk-only"]
            );
            *self.calls.lock().unwrap() += 1;
            let (data, error) = if self.fail {
                (
                    serde_json::Value::Null,
                    serde_json::json!({"code":"PREFLIGHT_BLOCKED","message":"synthetic"}),
                )
            } else {
                (
                    serde_json::json!({"accounts": self.rows}),
                    serde_json::Value::Null,
                )
            };
            Ok(acct_transport::ExecOutput {
                exit_code: Some(if self.fail { 3 } else { 0 }),
                stdout: serde_json::to_vec(&serde_json::json!({
                    "schema_version": 1, "command": "accounts", "ok": !self.fail,
                    "host": self.host, "generated_at": "2026-12-28T00:00:00Z",
                    "data": data, "warnings": [], "error": error
                }))
                .unwrap(),
                stderr: vec![],
            })
        }
    }
    impl ScopedProviderMock {
        fn query(&self) -> ProviderRoster {
            acct_transport::fleet::FleetService::new(self)
                .query_provider_roster(&self.node, AccountProvider::Agy)
        }
    }
    fn scoped_fixture() -> (Model, ManagedNode, ScopedProviderMock) {
        let mut model = Model::new(true);
        let node = model.nodes[0].clone();
        let snapshot = model.snapshots.get_mut(&node.id).unwrap();
        fixture_scoped_baseline(snapshot);
        snapshot.codex_read.checked_at = Some("old-codex".into());
        snapshot.agy_read.checked_at = Some("old-agy".into());
        let transport = ScopedProviderMock {
            node: node.clone(),
            host: snapshot.host.clone().unwrap(),
            rows: quota_history::rows(snapshot)
                .iter()
                .filter(|r| r.provider == AccountProvider::Agy)
                .cloned()
                .collect(),
            calls: Mutex::new(0),
            fail: false,
        };
        model.advance_snapshot_revision(&node.id);
        (model, node, transport)
    }
    #[test]
    fn scoped_agy_rpc_retains_other_provider_and_stable_quota_binding() {
        let (mut model, node, mut transport) = scoped_fixture();
        let old = model.snapshot(&node.id).unwrap().clone();
        let codex = quota_history::rows(&old)[0].clone();
        let agy = transport.rows[0].clone();
        model.note_quota_result(&node, &codex, Some("synthetic codex issue"));
        model.note_quota_result(&node, &agy, Some("synthetic agy issue"));
        let codex_attempt = model.quota_attempts[&Slot::of(&node, &codex)];
        let agy_attempt = model.quota_attempts[&Slot::of(&node, &agy)];
        let revision = model.snapshot_revision(&node.id);
        let codex_revision = model.provider_revision(&node.id, AccountProvider::Codex);
        let agy_revision = model.provider_revision(&node.id, AccountProvider::Agy);
        transport.rows[0].login_save_binding = Some("new-expiring-binding".into());
        transport.rows[0].project_name = Some("new display name".into());
        model.accept_provider_roster(&node, transport.query());
        let snapshot = model.snapshot(&node.id).unwrap();
        assert_eq!(*transport.calls.lock().unwrap(), 1);
        assert_eq!(snapshot.codex_read, old.codex_read);
        assert_eq!(snapshot.quota.data, old.quota.data);
        assert_eq!(
            snapshot.status.data.as_ref().unwrap().providers.codex,
            old.status.data.as_ref().unwrap().providers.codex
        );
        assert_eq!(model.snapshot_revision(&node.id), revision);
        assert_eq!(
            model.provider_revision(&node.id, AccountProvider::Codex),
            codex_revision
        );
        assert!(model.provider_revision(&node.id, AccountProvider::Agy) > agy_revision);
        assert_ne!(
            model.provider_checked_at(&node.id, AccountProvider::Agy),
            Some("old-agy")
        );
        assert_eq!(
            model.quota_attempts[&Slot::of(&node, &codex)],
            codex_attempt
        );
        assert_eq!(model.quota_attempts[&Slot::of(&node, &agy)], agy_attempt);
        assert_eq!(
            model.quota_issue(&node, &codex),
            Some("synthetic codex issue")
        );
        assert_eq!(model.quota_issue(&node, &agy), Some("synthetic agy issue"));
        transport.rows[0].quota_identity = Some("different-owner".into());
        model.accept_provider_roster(&node, transport.query());
        let snapshot = model.snapshot(&node.id).unwrap();
        assert!(!snapshot
            .quota
            .data
            .as_ref()
            .unwrap()
            .agy
            .iter()
            .any(|q| q.alias == agy.alias));
        assert_eq!(
            snapshot.quota.data.as_ref().unwrap().codex,
            old.quota.data.as_ref().unwrap().codex
        );
        assert!(!model.quota_attempts.contains_key(&Slot::of(&node, &agy)));
        assert!(model.quota_issue(&node, &agy).is_none());
        assert_eq!(
            model.quota_attempts[&Slot::of(&node, &codex)],
            codex_attempt
        );
    }
    #[test]
    fn scoped_failure_is_local_but_foreign_host_invalidates_entire_device() {
        let (mut model, node, mut transport) = scoped_fixture();
        let old = model.snapshot(&node.id).unwrap().clone();
        assert!(model.history.record(&old, old.quota.data.as_ref().unwrap()));
        let revision = model.snapshot_revision(&node.id);
        let history = model.history.encode();
        transport.fail = true;
        model.accept_provider_roster(&node, transport.query());
        let snapshot = model.snapshot(&node.id).unwrap();
        assert!(!quota_history::provider_ready(
            snapshot,
            AccountProvider::Agy
        ));
        assert!(quota_history::provider_ready(
            snapshot,
            AccountProvider::Codex
        ));
        assert!(snapshot.quota.data.as_ref().unwrap().agy.is_empty());
        assert_eq!(
            snapshot.quota.data.as_ref().unwrap().codex,
            old.quota.data.as_ref().unwrap().codex
        );
        assert_eq!(snapshot.codex_read, old.codex_read);
        assert_eq!(model.snapshot_revision(&node.id), revision);
        assert_eq!(model.history.encode(), history);
        transport.fail = false;
        model.accept_provider_roster(&node, transport.query());
        let snapshot = model.snapshot(&node.id).unwrap();
        assert!(quota_history::provider_ready(
            snapshot,
            AccountProvider::Agy
        ));
        assert_eq!(
            snapshot.quota.data.as_ref().unwrap().agy.len(),
            old.quota.data.as_ref().unwrap().agy.len()
        );
        assert_eq!(
            snapshot.quota.data.as_ref().unwrap().codex,
            old.quota.data.as_ref().unwrap().codex
        );
        transport.host.hostname = "foreign-fixture".into();
        model.accept_provider_roster(&node, transport.query());
        let snapshot = model.snapshot(&node.id).unwrap();
        assert!(snapshot.host.is_none() && snapshot.quota.data.is_none());
        for p in [AccountProvider::Codex, AccountProvider::Agy] {
            assert!(!quota_history::provider_ready(snapshot, p));
            assert!(model.provider_revision(&node.id, p) > revision);
        }
        assert_eq!(model.history.encode(), History::default().encode());
    }
    #[test]
    fn scoped_no_host_reply_invalidates_both_without_claiming_host_changed() {
        let (mut model, node, transport) = scoped_fixture();
        let mut result = transport.query();
        result.host = None;
        result.rows = None;
        result.error = Some(acct_protocol::ErrorInfo {
            code: "SSH_HOST_KEY_UNVERIFIED".into(),
            message: "synthetic".into(),
            details: None,
        });
        model.accept_provider_roster(&node, result);
        let snapshot = model.snapshot(&node.id).unwrap();
        assert!(snapshot.host.is_none() && snapshot.quota.data.is_none());
        assert!(!quota_history::provider_ready(
            snapshot,
            AccountProvider::Agy
        ));
        assert!(!quota_history::provider_ready(
            snapshot,
            AccountProvider::Codex
        ));
        let summary = snapshot.connectivity.summary.as_deref().unwrap();
        assert!(summary.contains("主机密钥未通过验证") && !summary.contains("身份已变化"));
    }

    #[test]
    fn scoped_late_result_never_overwrites_new_full_revision() {
        let (mut model, node, mut transport) = scoped_fixture();
        transport.rows[0].alias = "late".into();
        let result = transport.query();
        let (tx, rx) = mpsc::channel();
        tx.send(Ok(result)).unwrap();
        model.provider_refreshes.push(ProviderRefreshJob {
            expected: commands::CheckedDevice::new(&node, &model.preferences),
            provider: AccountProvider::Agy,
            node_revision: model.snapshot_revision(&node.id),
            provider_revision: model.provider_revision(&node.id, AccountProvider::Agy),
            pending: Pending {
                rx,
                permit: None,
                waker: None,
                consumed: false,
            },
        });
        let old = model.snapshot(&node.id).unwrap().accounts.data.clone();
        model.advance_snapshot_revision(&node.id);
        model.poll_provider_refreshes();
        assert!(model.provider_refreshes.is_empty());
        assert_eq!(model.snapshot(&node.id).unwrap().accounts.data, old);
    }

    #[test]
    fn full_roster_refresh_preserves_save_binding_only_changes_but_not_home_change() {
        let (mut model, node, _) = scoped_fixture();
        let old = model.snapshot(&node.id).unwrap().clone();
        let codex = quota_history::rows(&old)[0].clone();
        let agy = quota_history::rows(&old)[3].clone();
        model.note_quota_result(&node, &codex, Some("synthetic issue"));
        model.note_quota_result(&node, &agy, Some("synthetic issue"));
        let mut fresh = old.clone();
        fresh.quota = NodeCallOutcome::failure("not requested");
        if let Some(AccountsData::List(list)) = fresh.accounts.data.as_mut() {
            list.accounts[0].login_save_binding = Some("new-expiring-binding".into());
            list.accounts[3].project_name = Some("new display note".into());
            fresh.status.data.as_mut().unwrap().accounts = Some(list.accounts.clone());
        }
        model.accept_snapshot(fresh);
        let current = model.snapshot(&node.id).unwrap();
        assert_eq!(current.quota.data, old.quota.data);
        assert!(model.quota_attempts.contains_key(&Slot::of(&node, &codex)));
        assert!(model.quota_attempts.contains_key(&Slot::of(&node, &agy)));
        assert!(model.quota_issue(&node, &codex).is_some());
        let mut fresh = current.clone();
        fresh.quota = NodeCallOutcome::failure("not requested");
        if let Some(AccountsData::List(list)) = fresh.accounts.data.as_mut() {
            list.accounts[0].codex_home = Some("synthetic/new-home".into());
            fresh.status.data.as_mut().unwrap().accounts = Some(list.accounts.clone());
        }
        model.accept_snapshot(fresh);
        let current = model.snapshot(&node.id).unwrap();
        assert!(!current
            .quota
            .data
            .as_ref()
            .unwrap()
            .codex
            .iter()
            .any(|q| q.alias == codex.alias));
        assert!(!model.quota_attempts.contains_key(&Slot::of(&node, &codex)));
        assert!(model.quota_issue(&node, &codex).is_none());
        assert!(model.quota_attempts.contains_key(&Slot::of(&node, &agy)));
    }

    #[test]
    fn auto_quota_rejects_failed_provider_duplicate_and_identity_mismatch() {
        let m = Model::new(true);
        let s = m.snapshot("demo-local").unwrap();
        let row = quota_history::rows(s)[0].clone();
        let mut data = s.quota.data.clone().unwrap();
        data.codex
            .retain(|q| q.alias == row.alias && Some(q.scope) == row.scope);
        data.agy.clear();
        assert!(automatic_projection(success(data.clone()), &row).is_ok());
        let failed = NodeCallOutcome {
            evidence: Vec::new(),
            ok: false,
            data: Some(data.clone()),
            error: Some("PARTIAL_FAILURE".into()),
            exit_code: Some(2),
        };
        assert!(automatic_projection(failed, &row).is_err());
        let limited = acct_protocol::ErrorInfo {
            code: "QUOTA_RATE_LIMITED".into(),
            message: "fixture".into(),
            details: None,
        };
        let mut partial = data.clone();
        partial.codex_error = Some(limited);
        assert!(rate_limited(&success(partial.clone())));
        assert!(automatic_projection(success(partial), &row).is_err());
        let mut repeated = data.clone();
        repeated.codex.push(repeated.codex[0].clone());
        assert!(automatic_projection(success(repeated), &row).is_err());
        data.codex[0].quota_identity = Some("foreign".into());
        assert!(automatic_projection(success(data), &row).is_err());
    }

    #[test]
    fn banked_only_auto_projection_and_history_require_one_bound_receipt() {
        let m = Model::new(true);
        let snapshot = m.snapshot("demo-local").unwrap();
        let account = quota_history::rows(snapshot)[0].clone();
        let mut data = snapshot.quota.data.clone().unwrap();
        data.codex
            .retain(|q| q.alias == account.alias && Some(q.scope) == account.scope);
        data.agy.clear();
        let q = &mut data.codex[0];
        q.windows = Default::default();
        q.rate_limit_reset_credits = Some(acct_protocol::ResetCredits {
            available_count: 2,
            ..Default::default()
        });
        assert!(automatic_projection(success(data.clone()), &account).is_ok());
        let mut h = History::default();
        assert!(h.record(snapshot, &data));
        let restored = History::decode(Some(&h.encode()));
        let mut snap = snapshot.clone();
        snap.quota = NodeCallOutcome::failure("synthetic restart");
        assert!(!restored.restore(&mut snap).is_empty());
        assert_eq!(
            snap.quota.data.as_ref().unwrap().codex[0]
                .rate_limit_reset_credits
                .as_ref()
                .unwrap()
                .available_count,
            2
        );

        let mut invalid = vec![];
        for identity in [None, Some(String::new()), Some("other-identity".into())] {
            let mut bad = data.clone();
            bad.codex[0].quota_identity = identity;
            invalid.push(bad);
        }
        let mut wrong_home = data.clone();
        wrong_home.codex[0].codex_home = "other-home".into();
        invalid.push(wrong_home);
        let mut duplicate = data;
        duplicate.codex.push(duplicate.codex[0].clone());
        invalid.push(duplicate);
        for bad in invalid {
            assert!(automatic_projection(success(bad.clone()), &account).is_err());
            let mut h = History::default();
            assert!(!h.record(snapshot, &bad));
            assert_eq!(h.encode(), b"[]");
        }
    }

    #[test]
    fn history_invalidation_blocks_install_and_requires_durable_clear_after_failure() {
        let mut m = Model::new(true);
        let node = m.nodes[0].clone();
        let snap = m.snapshot(&node.id).unwrap().clone();
        assert!(m.history.record(&snap, snap.quota.data.as_ref().unwrap()));
        let row = quota_history::rows(&snap)[0].clone();
        m.forget_quota(&node, &row);
        assert!(!m.quota_history_ready() && !m.can_exit());
        m.history_failure(true, "fixture write error");
        assert!(m.history_dirty && m.history_required && !m.history_needs_retry());
        m.history_failure(true, "fixture retry error");
        assert!(m.history_needs_retry() && !m.can_exit());
        m.retry_history_write();
        assert!(!m.history_needs_retry() && !m.quota_history_ready());
        assert_eq!(m.history.encode(), b"[]");
    }

    #[test]
    fn new_same_alias_identity_clears_old_error_and_cooldown() {
        let mut m = Model::new(true);
        let node = m.nodes[0].clone();
        let old = quota_history::rows(m.snapshot(&node.id).unwrap())[0].clone();
        m.note_quota_result(&node, &old, Some("需重新登录"));
        let slot = Slot::of(&node, &old);
        assert!(m.quota_issues.contains_key(&slot) && m.quota_attempts.contains_key(&slot));
        let mut new = demo_snapshot(&node, 0);
        if let Some(AccountsData::List(list)) = new.accounts.data.as_mut() {
            list.accounts[0].quota_identity = Some("new-verified-grant".into());
        }
        new.quota = NodeCallOutcome::failure("quota not requested");
        m.accept_snapshot(new);
        assert!(!m.quota_issues.contains_key(&slot) && !m.quota_attempts.contains_key(&slot));
    }
    #[test]
    fn agy_exact_identity_route_project_zero_and_unsafe_error() {
        let m = Model::new(true);
        let snap = m.snapshot("demo-local").unwrap();
        for row in quota_history::rows(snap)
            .iter()
            .filter(|r| r.provider == AccountProvider::Agy)
        {
            let mut data = QuotaData::default();
            let mut q = snap
                .quota
                .data
                .as_ref()
                .unwrap()
                .agy
                .iter()
                .find(|q| q.alias == row.alias)
                .unwrap()
                .clone();
            q.buckets = Default::default();
            q.buckets.gemini_5h = Some(QuotaWindow {
                remaining_pct: 0.0,
                reset_at: None,
                reset_in_secs: None,
            });
            data.agy = vec![q.clone()];
            assert!(automatic_projection(success(data.clone()), row).is_ok());
            let mut history = History::default();
            assert!(history.record(snap, &data));
            let mut missing = data.clone();
            missing.agy[0].quota_identity = None;
            assert!(automatic_projection(success(missing.clone()), row).is_err());
            assert!(!History::default().record(snap, &missing));
            let mut routed = data.clone();
            routed.agy[0].location = Some("wrong".into());
            assert!(automatic_projection(success(routed.clone()), row).is_err());
            assert!(!History::default().record(snap, &routed));
            let mut moved = data.clone();
            moved.agy[0].active = !row.active;
            assert!(automatic_projection(success(moved), row).is_err());
            let mut unknown = data.clone();
            unknown.agy[0].buckets = Default::default();
            assert!(automatic_projection(success(unknown), row).is_err());
            let mut project = data.clone();
            project.agy[0].source = AgyQuotaSource::ProjectBilling;
            project.agy[0].buckets = Default::default();
            assert!(project_billing(row, Some(&project)));
            assert!(automatic_projection(success(project.clone()), row).is_ok());
            assert!(!History::default().record(snap, &project));
            project.agy[0].quota_identity = None;
            assert!(!project_billing(row, Some(&project)));
            let mut unsafe_data = data;
            unsafe_data.agy[0].error = Some(acct_protocol::ErrorInfo {
                code: "PREFLIGHT_BLOCKED".into(),
                message: "fixture".into(),
                details: Some(serde_json::json!({"reason":"shared_login_quota_unsafe"})),
            });
            assert_eq!(
                automatic_projection(
                    NodeCallOutcome {
                        evidence: Vec::new(),
                        ok: false,
                        data: Some(unsafe_data),
                        error: Some("PARTIAL_FAILURE".into()),
                        exit_code: Some(2)
                    },
                    row
                ),
                Err(AGY_SHARED_UNSAFE.into())
            );
        }
    }

    #[test]
    fn persisted_quota_does_not_cross_same_hostname_new_instance() {
        let model = Model::new(true);
        let node = model.nodes[0].clone();
        let mut snap = model.snapshot(&node.id).unwrap().clone();
        snap.host.as_mut().unwrap().evidence = Some(acct_protocol::HostEvidence {
            acct_version: "0.4.0".into(),
            instance_context: Some("a".repeat(64)),
            principal_context: Some("c".repeat(64)),
        });
        let mut history = History::default();
        assert!(history.record(&snap, snap.quota.data.as_ref().unwrap()));
        let restored = History::decode(Some(&history.encode()));
        let mut same = snap.clone();
        same.quota = NodeCallOutcome::not_requested("fixture");
        assert!(!restored.restore(&mut same).is_empty());
        let mut changed = snap.clone();
        changed
            .host
            .as_mut()
            .unwrap()
            .evidence
            .as_mut()
            .unwrap()
            .instance_context = Some("b".repeat(64));
        changed.quota = NodeCallOutcome::not_requested("fixture");
        assert!(restored.restore(&mut changed).is_empty());
        changed.host.as_mut().unwrap().evidence = None;
        assert!(restored.restore(&mut changed).is_empty());
    }

    #[test]
    fn uncertain_auto_save_is_not_dispatched_by_a_later_timer() {
        let mut model = Model::new(true);
        model.demo = false; // Pure settlement/scheduling, no workers.
        let node = model.nodes[0].clone();
        model.preferences.auto_save_logins = true;
        let failure = NodeCallOutcome {
            evidence: vec![acct_transport::fleet::CallEvidence::derived(
                acct_transport::fleet::CallCertainty::Uncertain,
                acct_transport::fleet::CallStage::Dispatch,
                None,
                None,
            )],
            ok: false,
            data: None,
            error: Some("synthetic private detail".into()),
            exit_code: None,
        };
        model.finish_auto_save(
            &node,
            AccountProvider::Codex,
            Ok(commands::automation::AutoSaveOutcome {
                result: failure,
                failure_code: Some("unavailable"),
                reservation: None,
            }),
        );
        assert!(model.refresh_queue.contains(&node.id));
        assert!(!model.auto_save_ready(&node, AccountProvider::Codex));
        assert!(model
            .auto_save_status(AccountProvider::Codex)
            .contains("未确认"));
        model.refresh_queue.clear();
        model.save_due = true;
        model.prepare_auto_save();
        assert!(!model
            .save_queue
            .iter()
            .any(|(_, p)| *p == AccountProvider::Codex));
        assert!(!model
            .auto_save_status(AccountProvider::Codex)
            .contains("synthetic"));
        model.finish_auto_save(
            &node,
            AccountProvider::Agy,
            Err("synthetic worker dropped".into()),
        );
        assert!(!model.auto_save_ready(&node, AccountProvider::Agy));
        assert!(model.refresh_queue.contains(&node.id));
    }

    #[test]
    fn startup_refocus_and_saved_receipt_survive_history_failure_without_live_calls() {
        let mut m = Model::new(true);
        m.demo = false; // exercises pure scheduling/settlement helpers only; no worker or update()
        let node = m.nodes[0].clone();
        m.preferences.auto_save_logins = true;
        m.history_required = true;
        m.history_write_failed = true;
        assert!(!m.quota_history_ready());
        m.prepare_auto_save();
        assert_eq!(m.save_queue.len(), 2);
        assert!(m.auto_save_status(AccountProvider::Codex).contains("等待"));
        m.save_queue.clear();
        m.finish_auto_save(
            &node,
            AccountProvider::Codex,
            Ok(commands::automation::AutoSaveOutcome {
                result: success(acct_protocol::AutoSaveData {
                    saved: true,
                    alias: Some("primary".into()),
                }),
                failure_code: None,
                reservation: None,
            }),
        );
        assert!(m
            .auto_save_status(AccountProvider::Codex)
            .contains("等待账号名单核对"));
        assert!(m.refresh_queue.contains(&node.id));
        m.refresh_queue.clear();
        m.mark_stale(&node, "synthetic post-save status failure");
        assert!(m
            .save_confirmations
            .contains_key(&provider_key(AccountProvider::Codex)));
        assert!(m
            .auto_save_status(AccountProvider::Codex)
            .contains("名单尚未确认"));
        assert!(m.auto_save_retry_allowed());
        m.request_auto_save();
        assert!(m.refresh_queue.contains(&node.id) && !m.save_due); // status check only
        m.refresh_queue.clear();
        m.accept_snapshot(demo_snapshot(&node, 0));
        assert!(m.save_confirmations.is_empty());
        assert!(m
            .auto_save_status(AccountProvider::Codex)
            .contains("已保存"));
        assert!(!m.save_due);
        m.finish_auto_save(
            &node,
            AccountProvider::Agy,
            Ok(commands::automation::AutoSaveOutcome {
                result: success(acct_protocol::AutoSaveData {
                    saved: false,
                    alias: None,
                }),
                failure_code: None,
                reservation: None,
            }),
        );
        assert!(m
            .auto_save_status(AccountProvider::Agy)
            .contains("未保存新登录"));
        m.set_foreground(false);
        m.prepare_auto_save();
        assert!(m.save_queue.is_empty());
        m.set_foreground(true);
        assert!(m.refresh_queue.contains(&node.id));
        m.prepare_auto_save();
        assert_eq!(m.save_queue.len(), 2);
        m.save_queue.clear();
        m.mark_stale(&node, "fixture");
        m.save_due = true;
        m.prepare_auto_save();
        assert!(m.save_queue.is_empty());
        assert!(m
            .auto_save_status(AccountProvider::Codex)
            .contains("已跳过"));
        m.preferences.auto_save_logins = false;
        assert_eq!(m.auto_save_status(AccountProvider::Codex), "已关闭");
    }

    #[test]
    fn magpie_numeric_windows_cannot_be_persisted_or_rebound_using_only_gateway_names_and_urls() {
        let m = Model::new(true);
        let node = m.nodes[0].clone();
        let snapshot = m.snapshot(&node.id).unwrap();
        let at = Utc::now().to_rfc3339();
        let fixture = |url: &str, remaining: u64| -> acct_protocol::MagpieQuotaData {
            serde_json::from_value(serde_json::json!({
                "gateway": url, "gateway_name": "same-display-label",
                "models": ["synthetic-not-a-window-id"],
                "quotas": [{
                    "provider": "synthetic-provider-a", "name": "same-account-label", "kind": "synthetic-kind",
                    "plan": "free-form-tenant-description", "read_at": at,
                    "windows": [{
                        "name": "same-window-label", "used": null, "remaining": remaining,
                        "limit": 78901234, "unit": "arbitrary-unit",
                        "display": "free-form-provider-reply", "resets_at": null, "aside": false
                    }, {
                        "name": "missing-amount", "used":null, "remaining":null, "limit":null,
                        "unit":"arbitrary-unit", "display":"arbitrary-empty-label", "resets_at":null, "aside":false
                    }],
                    "error": null
                }],
                "annotations": [], "error": null
            })).unwrap()
        };
        let gateways = vec![
            fixture("https://gateway-a.example.test/v1", 98765432),
            fixture("https://gateway-b.example.test/v1", 87654321),
        ];
        let magpie_only = QuotaData {
            magpie: Some(gateways[0].clone()),
            magpie_gateways: gateways.clone(),
            ..Default::default()
        };
        let mut history = History::default();
        assert!(!history.record(snapshot, &magpie_only));
        assert_eq!(history.encode(), b"[]");

        // Mixed genuine account-history readings must still persist, but nothing from the
        // Magpie response may be added, even if both gateways have the same display names.
        let baseline = snapshot.quota.data.as_ref().unwrap().clone();
        let mut reference = History::default();
        assert!(reference.record(snapshot, &baseline));
        let mut combined = baseline;
        combined.magpie = magpie_only.magpie;
        combined.magpie_gateways = magpie_only.magpie_gateways;
        assert!(history.record(snapshot, &combined));
        let encoded = history.encode();
        assert_eq!(encoded, reference.encode());

        // Status after restart can present identical gateway URLs and names even if API-key
        // ownership changed. No provider/window registry is returned by status. Do not
        // attach old numbers, synthesize zeroes, or infer a tenant from those labels.
        let mut restarted = Model::new(true);
        restarted.snapshots.clear();
        restarted.history = History::decode(Some(&encoded));
        let mut fresh = demo_snapshot(&node, 0);
        fresh.status.data.as_mut().unwrap().providers.magpie = acct_protocol::MagpieStatus {
            configured: Some(true),
            error: None,
            gateway: Some(gateways[0].gateway.clone()),
            gateways: gateways
                .iter()
                .map(|g| acct_protocol::MagpieGatewayRef {
                    url: g.gateway.clone(),
                    name: g.gateway_name.clone(),
                })
                .collect(),
        };
        fresh.quota = NodeCallOutcome::failure("synthetic status only");
        restarted.accept_snapshot(fresh);
        let restored = restarted
            .snapshot(&node.id)
            .unwrap()
            .quota
            .data
            .as_ref()
            .unwrap();
        assert!(!restored.codex.is_empty());
        assert!(restored.magpie.is_none() && restored.magpie_gateways.is_empty());
    }

    #[test]
    fn magpie_previous_values_stay_local_but_snapshot_revision_advances() {
        let mut m = Model::new(true);
        let node = m.nodes[0].clone();
        let other = m.nodes[1].clone();
        let gateway = "https://gateway.example.test/v1";
        let reading = acct_protocol::MagpieQuotaData {
            gateway: gateway.into(),
            ..Default::default()
        };
        let mut fresh = demo_snapshot(&node, 0);
        fresh.status.data.as_mut().unwrap().providers.magpie = acct_protocol::MagpieStatus {
            configured: Some(true),
            gateway: Some(gateway.into()),
            error: None,
            gateways: vec![],
        };
        fresh.quota = NodeCallOutcome::failure("status only");
        m.accept_snapshot(fresh.clone());
        // Production state refreshes never query quotas. Simulate the separate, validated query settlement.
        let data = m
            .snapshots
            .get_mut(&node.id)
            .unwrap()
            .quota
            .data
            .get_or_insert_with(QuotaData::default);
        data.magpie = Some(reading.clone());
        data.magpie_gateways = vec![reading.clone()];
        let before = m.snapshot_revision(&node.id);
        // Refresh of a different device must not invalidate the local reading.
        m.accept_snapshot(demo_snapshot(&other, 1));
        assert_eq!(m.snapshot_revision(&node.id), before);
        fresh.quota = NodeCallOutcome::failure("status only");
        m.accept_snapshot(fresh.clone());
        assert!(m.snapshot_revision(&node.id) > before);
        assert_eq!(
            m.snapshot(&node.id)
                .unwrap()
                .quota
                .data
                .as_ref()
                .unwrap()
                .magpie,
            Some(reading)
        );
        fresh.status.data.as_mut().unwrap().providers.magpie.gateway =
            Some("https://changed.example.test/v1".into());
        m.accept_snapshot(fresh);
        assert!(m
            .snapshot(&node.id)
            .unwrap()
            .quota
            .data
            .as_ref()
            .is_none_or(|data| data.magpie.is_none()));
        assert!(m.history.encode() == b"[]"); // no persistence from the URL-only gateway
    }
}
