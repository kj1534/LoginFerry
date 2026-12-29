//! Native local quota history: only opaque identity digests, numeric windows,
//! and the last confirmed available reset count; never persist free-form details.
//! No credentials, provider replies, account labels, raw endpoints or WebView profile.
use acct_protocol::{
    AccountEntry, AccountProvider, AccountScope, AccountsData, AgyQuotaBuckets, AgyQuotaEntry,
    AgyQuotaSource, CodexQuotaEntry, CodexQuotaSource, CodexQuotaWindows, QuotaData, QuotaWindow,
};
use acct_transport::{discovery::DeviceState, fleet::NodeSnapshot, ManagedNode};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const MAX_ENTRIES: usize = 500;
const MAX_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reading {
    key: String,
    node: String,
    connection: String,
    binding: String,
    source: Source,
    observed_at: DateTime<Utc>,
    windows: Vec<Option<QuotaWindow>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reset_count: Option<CachedResetCount>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CachedResetCount {
    available: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    details_at: Option<DateTime<Utc>>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Source {
    LiveRpc,
    LiveHttp,
    AgyUsageCli,
}
#[derive(Default)]
pub(crate) struct History {
    entries: BTreeMap<String, Reading>,
}
pub(crate) fn rows(snapshot: &NodeSnapshot) -> &[AccountEntry] {
    if !snapshot.accounts.ok {
        return &[];
    }
    match &snapshot.accounts.data {
        Some(AccountsData::List(list)) => &list.accounts,
        _ => &[],
    }
}
pub(crate) fn authoritative(snapshot: &NodeSnapshot) -> bool {
    snapshot.node.enabled
        && snapshot.connectivity.state == DeviceState::Ready
        && snapshot.status.ok
        && snapshot.accounts.ok
        && snapshot.host.is_some()
        && matches!(snapshot.accounts.data, Some(AccountsData::List(_)))
}
pub(crate) fn provider_overview(
    snapshot: &NodeSnapshot,
    provider: AccountProvider,
) -> Option<&acct_protocol::ProviderOverviewEvidence> {
    if !snapshot.status.ok {
        return None;
    }
    let marker = snapshot
        .status
        .data
        .as_ref()?
        .independent_providers
        .as_ref()?;
    if marker.version != 1 {
        return None;
    }
    let evidence = marker.provider(provider);
    (evidence.recovery.provider == provider
        && acct_protocol::valid_recovery_inspection(&evidence.recovery))
    .then_some(evidence)
}
pub(crate) fn shared_state(
    snapshot: &NodeSnapshot,
    provider: AccountProvider,
) -> acct_protocol::RecoveryState {
    provider_overview(snapshot, provider).map_or(acct_protocol::RecoveryState::Unknown, |e| {
        e.recovery.shared_state()
    })
}
pub(crate) fn provider_read_ready(snapshot: &NodeSnapshot, provider: AccountProvider) -> bool {
    authoritative(snapshot)
        && snapshot.provider_error(provider).is_none()
        && provider_overview(snapshot, provider).is_some_and(|e| {
            e.roster == acct_protocol::ReadKnowledge::Known && e.roster_problem.is_none()
        })
}
pub(crate) fn provider_ready(snapshot: &NodeSnapshot, provider: AccountProvider) -> bool {
    provider_read_ready(snapshot, provider)
        && shared_state(snapshot, provider) == acct_protocol::RecoveryState::Clear
        && provider_overview(snapshot, provider).is_some_and(|e| {
            e.processes == acct_protocol::ReadKnowledge::Known && e.process_problem.is_none()
        })
}
pub(crate) fn unique_row<'a>(
    snapshot: &'a NodeSnapshot,
    provider: AccountProvider,
    scope: Option<AccountScope>,
    alias: &str,
) -> Option<&'a AccountEntry> {
    if !provider_ready(snapshot, provider) {
        return None;
    }
    let mut found = rows(snapshot)
        .iter()
        .filter(|row| row.provider == provider && row.scope == scope && row.alias == alias);
    let row = found.next()?;
    if found.next().is_some() {
        return None;
    }
    Some(row)
}
pub(crate) fn project_account(row: &AccountEntry) -> bool {
    row.provider == AccountProvider::Agy
        && row.auth_method.as_deref().is_some_and(|method| {
            matches!(
                method.trim().to_ascii_lowercase().as_str(),
                "business" | "gcp"
            )
        })
}
/// Current Codex balance and cards must belong to the selected account, not
/// just its alias or directory. The same admission applies to display and history.
pub(crate) fn codex_receipt_binding(
    row: &AccountEntry,
    q: &CodexQuotaEntry,
) -> Result<(), &'static str> {
    if row.provider != AccountProvider::Codex || row.alias != q.alias || row.scope != Some(q.scope)
    {
        return Err("额度回执与所选账号不符");
    }
    if row.reauth_pending == Some(true) {
        return Err("尚未确认账号登录身份，请完成重新认证并刷新状态");
    }
    let Some(identity) = row
        .quota_identity
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    else {
        return Err("未能确认所选账号身份，请刷新设备状态后查询额度");
    };
    let Some(observed) = q.quota_identity.as_deref().filter(|s| !s.trim().is_empty()) else {
        return Err("额度回执未提供账号身份，未采用本次读数");
    };
    if observed != identity {
        return Err("额度回执的账号身份不一致，请刷新状态");
    }
    if row.codex_home.as_ref().is_some_and(|p| p != &q.codex_home) {
        return Err("账号登录目录已变更，请刷新状态");
    }
    Ok(())
}
pub(crate) fn unique_codex_receipt(data: &QuotaData, q: &CodexQuotaEntry) -> bool {
    data.codex
        .iter()
        .filter(|r| r.alias == q.alias && r.scope == q.scope)
        .count()
        == 1
}

/// AGY observations must prove the selected route, including shared-vs-saved identity.
pub(crate) fn agy_receipt_matches(row: &AccountEntry, q: &AgyQuotaEntry) -> bool {
    row.provider == AccountProvider::Agy
        && row.scope.is_none()
        && row.alias == q.alias
        && row.reauth_pending != Some(true)
        && row
            .quota_identity
            .as_ref()
            .is_some_and(|id| !id.trim().is_empty())
        && q.quota_identity == row.quota_identity
        && q.active == row.active
        && q.auth_method == row.auth_method
        && q.project_id == row.project_id
        && q.location == row.location
}
fn hash<T: Serialize>(value: &T) -> String {
    // Every input is a fixed tuple of already validated protocol types.
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    format!("{:x}", Sha256::digest(bytes))
}
fn node_hash(node: &ManagedNode) -> String {
    hash(&node.id)
}
fn connection(node: &ManagedNode) -> String {
    hash(&(
        &node.id,
        &node.target,
        &node.acct_bin,
        &node.os_hint,
        node.enabled,
    ))
}
fn key(node: &ManagedNode, row: &AccountEntry) -> String {
    hash(&(&node.id, row.provider, row.scope, &row.alias))
}
fn binding(snapshot: &NodeSnapshot, row: &AccountEntry) -> Option<String> {
    let host = snapshot.host.as_ref()?;
    let identity = row
        .quota_identity
        .as_deref()
        .filter(|v| !v.trim().is_empty())?;
    if row.reauth_pending == Some(true) || project_account(row) {
        return None;
    }
    Some(hash(&(
        "quota-history-host-context-v1",
        host,
        identity,
        row.provider,
        row.scope,
        &row.alias,
        &row.codex_home,
        &row.auth_method,
        &row.project_id,
        &row.location,
        row.active,
    )))
}
fn valid_time(t: DateTime<Utc>) -> bool {
    let now = Utc::now();
    t <= now && now - t <= Duration::days(30)
}
fn clean_window(window: &Option<QuotaWindow>) -> Option<QuotaWindow> {
    let item = window.as_ref()?;
    if !item.remaining_pct.is_finite() || !(0.0..=100.0).contains(&item.remaining_pct) {
        return None;
    }
    Some(QuotaWindow {
        remaining_pct: item.remaining_pct,
        reset_at: item
            .reset_at
            .as_ref()
            .and_then(|v| DateTime::parse_from_rfc3339(v).ok())
            .map(|t| t.with_timezone(&Utc).to_rfc3339()),
        reset_in_secs: None,
    })
}
fn digest_shape(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|x| x.is_ascii_hexdigit() && !x.is_ascii_uppercase())
}
fn sane_entry(item: &Reading) -> bool {
    [&item.key, &item.node, &item.connection, &item.binding]
        .into_iter()
        .all(|s| digest_shape(s))
        && valid_time(item.observed_at)
        && item.windows.len()
            == if item.source == Source::AgyUsageCli {
                4
            } else {
                2
            }
        && item.reset_count.as_ref().is_none_or(|r| {
            item.source != Source::AgyUsageCli && r.details_at.is_none_or(valid_time)
        })
        && (item.windows.iter().any(Option::is_some) || item.reset_count.is_some())
        && item.windows.iter().all(|w| {
            w.as_ref()
                .is_none_or(|w| clean_window(&Some(w.clone())).as_ref() == Some(w))
        })
}
impl History {
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }
    pub(crate) fn decode(bytes: Option<&[u8]>) -> Self {
        let Some(bytes) = bytes.filter(|b| b.len() <= MAX_BYTES) else {
            return Self::default();
        };
        let Ok(list) = serde_json::from_slice::<Vec<Reading>>(bytes) else {
            return Self::default();
        };
        Self {
            entries: list
                .into_iter()
                .take(MAX_ENTRIES)
                .filter(sane_entry)
                .map(|e| (e.key.clone(), e))
                .collect(),
        }
    }
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut items = self
            .entries
            .values()
            .filter(|e| valid_time(e.observed_at))
            .collect::<Vec<_>>();
        items.sort_by_key(|e| std::cmp::Reverse(e.observed_at));
        items.truncate(MAX_ENTRIES);
        serde_json::to_vec(&items).unwrap_or_else(|_| b"[]".to_vec())
    }
    pub(crate) fn reconcile_nodes(&mut self, nodes: &[ManagedNode]) -> bool {
        let valid: BTreeMap<_, _> = nodes
            .iter()
            .map(|n| (node_hash(n), connection(n)))
            .collect();
        let before = self.entries.len();
        self.entries
            .retain(|_, r| valid.get(&r.node) == Some(&r.connection) && valid_time(r.observed_at));
        self.entries.len() != before
    }
    pub(crate) fn reconcile_snapshot(&mut self, snapshot: &NodeSnapshot) -> bool {
        if !authoritative(snapshot) {
            return false;
        }
        let node = node_hash(&snapshot.node);
        let valid: BTreeMap<_, _> = rows(snapshot)
            .iter()
            .filter_map(|r| {
                let current = unique_row(snapshot, r.provider, r.scope, &r.alias)?;
                Some((key(&snapshot.node, current), binding(snapshot, current)?))
            })
            .collect();
        let agy_known = provider_ready(snapshot, AccountProvider::Agy);
        let codex_known = provider_ready(snapshot, AccountProvider::Codex);
        let before = self.entries.len();
        self.entries.retain(|k, e| {
            e.node != node
                || (e.source == Source::AgyUsageCli && !agy_known)
                || (e.source != Source::AgyUsageCli && !codex_known)
                || (valid.get(k) == Some(&e.binding)
                    && connection(&snapshot.node) == e.connection
                    && valid_time(e.observed_at))
        });
        self.entries.len() != before
    }
    /// A scoped roster refresh may invalidate only that provider's known
    /// identity-bound cache. Never prune the unchanged provider by age or alias.
    pub(crate) fn reconcile_provider(
        &mut self,
        snapshot: &NodeSnapshot,
        provider: AccountProvider,
    ) -> bool {
        if !provider_ready(snapshot, provider) {
            return false;
        }
        let node = node_hash(&snapshot.node);
        let valid: BTreeMap<_, _> = rows(snapshot)
            .iter()
            .filter(|r| r.provider == provider)
            .filter_map(|row| {
                let row = unique_row(snapshot, provider, row.scope, &row.alias)?;
                Some((key(&snapshot.node, row), binding(snapshot, row)?))
            })
            .collect();
        let before = self.entries.len();
        self.entries.retain(|key, entry| {
            entry.node != node
                || (entry.source == Source::AgyUsageCli) != (provider == AccountProvider::Agy)
                || (valid.get(key) == Some(&entry.binding)
                    && connection(&snapshot.node) == entry.connection
                    && valid_time(entry.observed_at))
        });
        before != self.entries.len()
    }
    pub(crate) fn forget_node(&mut self, node: &ManagedNode) -> bool {
        let node = node_hash(node);
        let before = self.entries.len();
        self.entries.retain(|_, entry| entry.node != node);
        before != self.entries.len()
    }

    pub(crate) fn forget(&mut self, node: &ManagedNode, row: &AccountEntry) -> bool {
        self.entries.remove(&key(node, row)).is_some()
    }
    pub(crate) fn record(&mut self, snapshot: &NodeSnapshot, data: &QuotaData) -> bool {
        // Magpie status identifies a URL/display name, not the configured grant or tenant.
        // Its quota/window names, units and displayed amounts are arbitrary response text;
        // there is no stable roster to rebind numeric windows after restart. In particular,
        // hashing the URL or labels cannot distinguish a new grant at the same endpoint.
        // Persist only the explicitly identity-bound providers below.
        let mut changed = false;
        let mut add = |row: &AccountEntry,
                       observed: Option<&str>,
                       source: Source,
                       ws: Vec<Option<QuotaWindow>>,
                       reset_count: Option<CachedResetCount>| {
            let Some(at) = observed
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|t| t.with_timezone(&Utc))
            else {
                return;
            };
            let Some(bound) = binding(snapshot, row) else {
                return;
            };
            let windows = ws.iter().map(clean_window).collect::<Vec<_>>();
            if !valid_time(at) || (!windows.iter().any(Option::is_some) && reset_count.is_none()) {
                return;
            }
            let k = key(&snapshot.node, row);
            if self
                .entries
                .get(&k)
                .is_some_and(|r| r.binding == bound && r.observed_at >= at)
            {
                return;
            }
            self.entries.insert(
                k.clone(),
                Reading {
                    key: k,
                    node: node_hash(&snapshot.node),
                    connection: connection(&snapshot.node),
                    binding: bound,
                    source,
                    observed_at: at,
                    windows,
                    reset_count,
                },
            );
            changed = true;
        };
        for q in &data.codex {
            let Some(row) = unique_row(snapshot, AccountProvider::Codex, Some(q.scope), &q.alias)
            else {
                continue;
            };
            if q.error.is_some()
                || codex_receipt_binding(row, q).is_err()
                || !unique_codex_receipt(data, q)
            {
                continue;
            }
            let source = match q.source {
                CodexQuotaSource::LiveRpc => Source::LiveRpc,
                CodexQuotaSource::LiveHttp => Source::LiveHttp,
                _ => continue,
            };
            add(
                row,
                q.snapshot_at.as_deref(),
                source,
                vec![q.windows.five_hour.clone(), q.windows.seven_day.clone()],
                q.rate_limit_reset_credits.as_ref().and_then(|c| {
                    let details_at = match &c.details_snapshot_at {
                        Some(s) => Some(DateTime::parse_from_rfc3339(s).ok()?.with_timezone(&Utc)),
                        None => None,
                    };
                    details_at
                        .is_none_or(valid_time)
                        .then_some(CachedResetCount {
                            available: c.available_count,
                            details_at,
                        })
                }),
            );
        }
        for q in &data.agy {
            let Some(row) = unique_row(snapshot, AccountProvider::Agy, None, &q.alias) else {
                continue;
            };
            if data.agy_error.is_some()
                || q.error.is_some()
                || !agy_receipt_matches(row, q)
                || project_account(row)
                || q.source != AgyQuotaSource::AgyUsageCli
                || data.agy.iter().filter(|r| r.alias == q.alias).count() != 1
            {
                continue;
            }
            add(
                row,
                q.snapshot_at.as_deref(),
                Source::AgyUsageCli,
                vec![
                    q.buckets.gemini_5h.clone(),
                    q.buckets.gemini_weekly.clone(),
                    q.buckets.third_party_5h.clone(),
                    q.buckets.third_party_weekly.clone(),
                ],
                None,
            );
        }
        if self.entries.len() > MAX_ENTRIES {
            let mut keys = self
                .entries
                .values()
                .map(|e| (e.observed_at, e.key.clone()))
                .collect::<Vec<_>>();
            keys.sort();
            for (_, k) in keys.into_iter().take(self.entries.len() - MAX_ENTRIES) {
                self.entries.remove(&k);
            }
        }
        changed
    }
    /// Fresh authoritative roster first; only reconstruct values from validated history.
    /// Return opaque row keys whose observations were restored rather than queried.
    pub(crate) fn restore(
        &self,
        snapshot: &mut NodeSnapshot,
    ) -> Vec<(AccountProvider, Option<AccountScope>, String)> {
        self.restore_matching(snapshot, None)
    }
    pub(crate) fn restore_provider(
        &self,
        snapshot: &mut NodeSnapshot,
        provider: AccountProvider,
    ) -> Vec<(AccountProvider, Option<AccountScope>, String)> {
        self.restore_matching(snapshot, Some(provider))
    }
    fn restore_matching(
        &self,
        snapshot: &mut NodeSnapshot,
        provider: Option<AccountProvider>,
    ) -> Vec<(AccountProvider, Option<AccountScope>, String)> {
        if !authoritative(snapshot) {
            return vec![];
        }
        let mut data = snapshot.quota.data.clone().unwrap_or_default();
        let mut restored = vec![];
        for row in rows(snapshot) {
            if provider.is_some_and(|provider| provider != row.provider) {
                continue;
            }
            if unique_row(snapshot, row.provider, row.scope, &row.alias).is_none() {
                continue;
            }
            let Some(bound) = binding(snapshot, row) else {
                continue;
            };
            let Some(h) = self.entries.get(&key(&snapshot.node, row)) else {
                continue;
            };
            if h.binding != bound
                || h.connection != connection(&snapshot.node)
                || h.node != node_hash(&snapshot.node)
                || !sane_entry(h)
            {
                continue;
            }
            let w = |idx| h.windows.get(idx).cloned().flatten();
            let at = Some(h.observed_at.to_rfc3339());
            match row.provider {
                AccountProvider::Codex if h.source != Source::AgyUsageCli => {
                    let Some(scope) = row.scope else {
                        continue;
                    };
                    if data
                        .codex
                        .iter()
                        .any(|q| q.alias == row.alias && q.scope == scope)
                    {
                        continue;
                    }
                    data.codex.push(CodexQuotaEntry {
                        alias: row.alias.clone(),
                        quota_identity: row.quota_identity.clone(),
                        scope,
                        codex_home: row.codex_home.clone().unwrap_or_default(),
                        email: row.email.clone(),
                        plan: None,
                        source: if h.source == Source::LiveRpc {
                            CodexQuotaSource::LiveRpc
                        } else {
                            CodexQuotaSource::LiveHttp
                        },
                        snapshot_at: at,
                        ordinary_usage_allowed: None,
                        rate_limit_reset_credits: h.reset_count.as_ref().map(|r| {
                            acct_protocol::ResetCredits {
                                available_count: r.available,
                                details_snapshot_at: r.details_at.map(|d| d.to_rfc3339()),
                                ..Default::default()
                            }
                        }),
                        windows: CodexQuotaWindows {
                            five_hour: w(0),
                            seven_day: w(1),
                        },
                        fallback_reason: Some("本地历史额度，尚未重新查询".into()),
                        error: None,
                    });
                }
                AccountProvider::Agy if h.source == Source::AgyUsageCli => {
                    if data.agy.iter().any(|q| q.alias == row.alias) {
                        continue;
                    }
                    data.agy.push(AgyQuotaEntry {
                        alias: row.alias.clone(),
                        quota_identity: row.quota_identity.clone(),
                        active: row.active,
                        source: AgyQuotaSource::AgyUsageCli,
                        agy_version: None,
                        snapshot_at: at,
                        buckets: AgyQuotaBuckets {
                            gemini_5h: w(0),
                            gemini_weekly: w(1),
                            third_party_5h: w(2),
                            third_party_weekly: w(3),
                        },
                        error: None,
                        auth_method: row.auth_method.clone(),
                        project_id: row.project_id.clone(),
                        location: row.location.clone(),
                        user_tier: row.user_tier.clone(),
                        billing_note: Some("本地历史额度，尚未重新查询".into()),
                    });
                }
                _ => continue,
            }
            restored.push((row.provider, row.scope, row.alias.clone()));
        }
        if !restored.is_empty() {
            if provider.is_some() {
                // Do not replace aggregate success/error flags from the prior
                // actual quota call when restoring just a historical provider.
                snapshot.quota.data = Some(data);
            } else {
                snapshot.quota.data = Some(data);
                snapshot.quota.ok = true;
                snapshot.quota.error = None;
                snapshot.quota.exit_code = None;
                crate::commands::derived_evidence(
                    &mut snapshot.quota.evidence,
                    acct_transport::fleet::CallCertainty::NotRequested,
                    acct_transport::fleet::CallStage::Aggregate,
                );
            }
        }
        restored
    }
}
