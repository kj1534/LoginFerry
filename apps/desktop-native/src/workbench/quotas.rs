//! A request queue retains one ticket per selected row. Backend batches never widen selection.
use super::guards::*;
use crate::{
    commands::{self, QuotaBatchQuery, QuotaBatchResult, QuotaQuery},
    model::{Model, Pending},
};
use acct_protocol::{
    AccountEntry, AccountProvider, AccountScope, AgyQuotaSource, CodexQuotaEntry, CodexQuotaSource,
    HostInfo, MagpieStatus, QuotaData, QuotaWindow, ResetCredit, ResetCreditExpiryStatus,
    ResetCreditStatus, ResetCreditType, ResetCredits,
};
use acct_transport::{
    fleet::{NodeCallOutcome, NodeSnapshot},
    ManagedNode,
};
use std::{
    collections::{BTreeMap, VecDeque},
    path::PathBuf,
};

/// A quota receipt belongs to the selected slot only when both sides carry
/// the same established identity and it is the unique response for this slot.
pub(super) fn exact_codex_reading<'a>(
    account: &AccountEntry,
    data: &'a QuotaData,
) -> Result<Option<&'a CodexQuotaEntry>, &'static str> {
    let mut rows = data
        .codex
        .iter()
        .filter(|q| q.alias == account.alias && Some(q.scope) == account.scope);
    let Some(row) = rows.next() else {
        return Ok(None);
    };
    if rows.next().is_some() {
        return Err("收到同一账号的多个额度回执，无法确认读数");
    }
    crate::quota_history::codex_receipt_binding(account, row)?;
    Ok(Some(row))
}

// A disclosed balance and its per-card details belong on the same visible card.
pub(super) fn render_reset_cards(ui: &mut cpui::Ui<'_>, q: &CodexQuotaEntry, historical: bool) {
    let (heading, lines) = reset_card_lines(q, historical);
    if q.rate_limit_reset_credits.is_none() {
        let hint = if historical || q.source == CodexQuotaSource::RolloutCache {
            "历史记录没有可用次数，不代表 0 次。刷新实时额度重新查询。"
        } else {
            "这次没有得到重置卡次数，不代表 0 次。可在 ChatGPT 的 Codex 用量设置核对。"
        };
        ui.text(heading)
            .text_sm()
            .muted()
            .w_fill()
            .tooltip(hint)
            .aria_description(hint);
    } else {
        ui.text(heading).text_sm().font_semibold().w_fill();
    }
    for line in lines {
        ui.text(line).text_sm().w_fill();
    }
}
fn reset_stamp(raw: &str) -> Option<String> {
    chrono::DateTime::parse_from_rfc3339(raw).ok().map(|t| {
        t.with_timezone(&chrono::Local)
            .format("%Y-%m-%d %H:%M")
            .to_string()
    })
}
fn as_card_row(index: usize, row: &ResetCredit) -> Vec<String> {
    let mut parts = vec![format!("重置卡 {}", index + 1)];
    let label = match row.reset_type {
        Some(ResetCreditType::CodexRateLimits) => "Codex 额度重置",
        Some(ResetCreditType::Unknown) => "未识别的重置类型",
        None => "未提供重置类型",
    };
    match row.name.trim() {
        "" => {}
        "Full reset (Weekly + 5 hr)" => parts.push("完整重置（7 天 + 5 小时）".into()),
        "Codex reset" if row.reset_type.is_none() => {}
        title => parts.push(title.into()),
    }
    parts.push(label.into());
    parts.push(
        match row.status {
            Some(ResetCreditStatus::Available) => "可用",
            Some(ResetCreditStatus::Redeeming) => "兑换处理中",
            Some(ResetCreditStatus::Redeemed) => "已兑换",
            Some(ResetCreditStatus::Unknown) => "状态未识别",
            None => "未提供状态",
        }
        .into(),
    );
    parts.push(match row.expires_at.as_deref().and_then(reset_stamp) {
        Some(at) => format!("{at} 到期"),
        None => match row.expiry_status {
            Some(ResetCreditExpiryStatus::Never) if row.expires_at.is_none() => "无到期期限".into(),
            Some(ResetCreditExpiryStatus::Invalid) => "到期时间格式无法识别".into(),
            _ if row.expires_at.is_some() => "到期时间格式无法识别".into(),
            _ => "未提供到期时间".into(),
        },
    });
    let mut lines = vec![parts.join(" · ")];
    if let Some(at) = row.granted_at.as_deref().and_then(reset_stamp) {
        lines.push(format!("获得时间：{at}"));
    }
    if let Some(desc) = row.description.as_deref().filter(|s| !s.trim().is_empty()) {
        lines.push(format!(
            "官方说明：{}",
            if desc == "Ready to redeem" {
                "可兑换"
            } else {
                desc
            }
        ));
    }
    lines
}
fn read_detail_problem(summary: &ResetCredits) -> Option<String> {
    let error = summary.details_error.as_ref()?;
    use acct_protocol::error_codes as code;
    let reason = match error.code.as_str() {
        code::CREDENTIAL_INVALID => "登录已失效或身份核对失败",
        code::QUOTA_FORBIDDEN => "服务端拒绝读取",
        code::QUOTA_RATE_LIMITED => "读取受到限流",
        code::QUOTA_TIMEOUT => "读取超时",
        code::QUOTA_NETWORK => "连接失败",
        _ => "响应没有可用的重置卡数据",
    };
    let http = error
        .details
        .as_ref()
        .and_then(|v| v["http_status"].as_u64())
        .filter(|v| (100..=599).contains(v));
    Some(format!(
        "重置卡明细查询失败：{reason}{}。仍显示本次用量查询得到的数据。",
        http.map_or_else(String::new, |v| format!("（HTTP {v}）"))
    ))
}
fn reset_card_lines(q: &CodexQuotaEntry, historical: bool) -> (String, Vec<String>) {
    let cached = historical || q.source == CodexQuotaSource::RolloutCache;
    let Some(summary) = &q.rate_limit_reset_credits else {
        let reason = if cached {
            "历史记录未含次数"
        } else if q.source == CodexQuotaSource::LiveRpc {
            "Codex 原生未提供"
        } else {
            "用量接口未提供"
        };
        return (format!("重置卡：次数未知（{reason}）"), vec![]);
    };
    let mut title = format!(
        "重置卡：{}{} 次可用",
        if cached { "上次 " } else { "" },
        summary.available_count
    );
    if let Some(total) = summary.total_earned_count {
        title.push_str(&format!(" · 累计获得 {total} 次"));
    }
    let source = if summary.details_snapshot_at.is_some() {
        "ChatGPT 重置卡明细接口"
    } else {
        match q.source {
            CodexQuotaSource::LiveRpc => "Codex 原生额度读取",
            CodexQuotaSource::LiveHttp => "ChatGPT 用量接口",
            CodexQuotaSource::RolloutCache => "本地额度缓存",
        }
    };
    let at = summary
        .details_snapshot_at
        .as_deref()
        .or(q.snapshot_at.as_deref())
        .and_then(reset_stamp);
    let mut lines = vec![format!(
        "{source}{}{}",
        if cached {
            " · 历史数据（非实时）"
        } else {
            ""
        },
        at.map_or_else(String::new, |s| format!(" · {s}（本地时间）"))
    )];
    let n = summary.available_count;
    let mut incomplete = false;
    match &summary.credits {
        None if cached => lines.push(
            "历史记录只保存当时的可用次数，不含逐卡到期时间。可刷新实时额度重新查询明细。".into(),
        ),
        None if n > 0 => {
            lines.push(format!("本次仅确认 {n} 次可用，未提供逐卡类型及到期时间。"));
            incomplete = true;
        }
        Some(rows) if rows.is_empty() && n > 0 => {
            lines.push(format!("本次确认 {n} 次可用，明细列表为空，没有逐卡信息。"));
            incomplete = true;
        }
        Some(rows) if !rows.is_empty() => {
            for (i, row) in rows.iter().enumerate() {
                lines.extend(as_card_row(i, row));
            }
            // Unknown status rows are displayed but cannot be individually asserted usable.
            let known = rows
                .iter()
                .filter(|r| r.status == Some(ResetCreditStatus::Available))
                .count() as u64;
            let unknown = rows
                .iter()
                .filter(|r| matches!(r.status, None | Some(ResetCreditStatus::Unknown)))
                .count() as u64;
            let unaccounted = n.saturating_sub(known + unknown);
            if unaccounted > 0 {
                lines.push(format!("还有 {unaccounted} 次可用重置未提供对应逐卡明细。"));
                incomplete = true;
            }
            if unknown > 0 {
                lines.push(format!(
                    "{unknown} 张卡的状态未获确认；可用总次数以服务端返回的 {n} 次为准。"
                ));
                incomplete = true;
            }
            if known > n {
                lines.push("明细状态与可用总次数不一致，以服务端可用总次数为准。".into());
                incomplete = true;
            }
            incomplete |= rows.iter().any(|r| {
                !matches!(r.reset_type, Some(ResetCreditType::CodexRateLimits))
                    || r.expires_at.as_deref().and_then(reset_stamp).is_none()
                        && r.expiry_status != Some(ResetCreditExpiryStatus::Never)
            });
        }
        _ => {}
    }
    if let Some(problem) = read_detail_problem(summary) {
        lines.push(problem);
        incomplete = true;
    }
    if incomplete {
        lines.push(
            "如需核对缺少的明细，可在 ChatGPT 的 Codex 用量设置查看。缺少明细不表示重置卡已到期。"
                .into(),
        );
    }
    (title, lines)
}

/// The two CLI features have different consumers and must not share a sticky
/// translated error message. A confirmed `--direct` rejection affects both
/// account providers; a `--gateway` rejection affects only gateway queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum QuotaCapability {
    DirectAccounts,
    GatewayFilter,
}

#[derive(Debug, Clone, Copy)]
struct CapabilityFailure {
    capability: QuotaCapability,
    revision: u64,
}

fn cli_version(snapshot: &NodeSnapshot) -> Option<&str> {
    snapshot.status.data.as_ref()?.cli_version.as_deref()
}

fn local_acct_bin(model: &Model, node: &ManagedNode) -> Option<PathBuf> {
    (node.target == acct_transport::NodeTarget::Local)
        .then(|| model.preferences.local_acct_bin_path())
        .flatten()
}

#[derive(Debug, Clone)]
pub(super) struct Target {
    pub node: ManagedNode,
    pub host: Option<HostInfo>,
    cli_version: Option<String>,
    pub account: Option<AccountEntry>,
    pub magpie: Option<MagpieStatus>,
    magpie_urls: Vec<String>,
}
impl Target {
    pub fn account(node: &ManagedNode, snapshot: &NodeSnapshot, account: &AccountEntry) -> Self {
        Self {
            node: node.clone(),
            host: snapshot.host.clone(),
            cli_version: cli_version(snapshot).map(str::to_owned),
            account: Some(account.clone()),
            magpie: None,
            magpie_urls: vec![],
        }
    }
    pub fn magpie(node: &ManagedNode, snapshot: &NodeSnapshot) -> Self {
        let gateways = snapshot
            .status
            .data
            .as_ref()
            .map(|s| configured_urls(&s.providers.magpie))
            .unwrap_or_default();
        Self::magpie_gateways(node, snapshot, gateways)
    }
    pub fn magpie_gateways(
        node: &ManagedNode,
        snapshot: &NodeSnapshot,
        gateways: Vec<String>,
    ) -> Self {
        Self {
            node: node.clone(),
            host: snapshot.host.clone(),
            cli_version: cli_version(snapshot).map(str::to_owned),
            account: None,
            magpie: snapshot
                .status
                .data
                .as_ref()
                .map(|s| s.providers.magpie.clone()),
            magpie_urls: gateways,
        }
    }
    pub fn magpie_urls(&self) -> &[String] {
        &self.magpie_urls
    }
    pub fn key(&self) -> String {
        let (provider, scope, alias) = match &self.account {
            Some(a) => (
                provider_name(a.provider),
                scope_label(a.scope),
                a.alias.as_str(),
            ),
            None => ("Magpie", "", ""),
        };
        serde_json::to_string(&(&self.node.id, provider, scope, alias)).unwrap_or_default()
    }
    pub fn valid(&self, model: &Model) -> bool {
        if !model.node_matches(&self.node) {
            return false;
        }
        let Some(snapshot) = model.snapshot(&self.node.id) else {
            return false;
        };
        if !same_node(&snapshot.node, &self.node)
            || snapshot.host != self.host
            || cli_version(snapshot) != self.cli_version.as_deref()
            || provider_reason(Some(snapshot), self.account.as_ref().map(|a| a.provider)).is_some()
        {
            return false;
        }
        match &self.account {
            Some(a) => {
                !crate::quota_history::project_account(a)
                    && !(a.provider == AccountProvider::Agy && a.active)
                    && snapshot
                        .status
                        .data
                        .as_ref()
                        .and_then(|s| s.cli_version.as_ref())
                        .is_some()
                    && unique_row(accounts(snapshot), a).is_some_and(|row| binding_equal(a, row))
            }
            None => {
                snapshot
                    .status
                    .data
                    .as_ref()
                    .and_then(|s| s.independent_providers.as_ref())
                    .is_some_and(|e| {
                        e.version == 1 && e.magpie == acct_protocol::ReadKnowledge::Known
                    })
                    && self.magpie.as_ref().is_some_and(|g| {
                        let configured = configured_urls(g);
                        g.configured == Some(true)
                            && g.error.is_none()
                            && !self.magpie_urls.is_empty()
                            && gateway_set(&self.magpie_urls, &self.node.id).is_some()
                            && self.magpie_urls.iter().all(|url| configured.contains(url))
                    })
                    && snapshot.status.data.as_ref().map(|s| &s.providers.magpie)
                        == self.magpie.as_ref()
            }
        }
    }
    fn capability(&self) -> QuotaCapability {
        if self.account.is_some() {
            QuotaCapability::DirectAccounts
        } else {
            QuotaCapability::GatewayFilter
        }
    }
    fn capability_revision(&self, model: &Model) -> u64 {
        match &self.account {
            Some(row) => model.provider_revision(&self.node.id, row.provider),
            None => model.snapshot_revision(&self.node.id),
        }
    }
    /// Classify only an explicit command-level rejection of the flag that was
    /// actually sent. A provider/row failure, or a partial response, is never
    /// evidence that the device's CLI lacks this feature.
    fn rejected_capability(&self, outcome: &NodeCallOutcome<QuotaData>) -> Option<QuotaCapability> {
        if outcome.ok || outcome.data.is_some() {
            return None;
        }
        let reason = outcome.error.as_deref()?;
        let reason = reason.strip_prefix("invalid target: ").unwrap_or(reason);
        let (fixed_prefix, legacy_flag) = match self.capability() {
            QuotaCapability::DirectAccounts => (
                "此设备上的 acct 不支持直接查额",
                "unexpected argument '--direct'",
            ),
            QuotaCapability::GatewayFilter => (
                "此设备上的 acct 不支持按网关查额",
                "unexpected argument '--gateway'",
            ),
        };
        let reported = reason == fixed_prefix
            || reason
                .strip_prefix(fixed_prefix)
                .is_some_and(|suffix| suffix.starts_with('，') || suffix.starts_with(','));
        let legacy = outcome.exit_code == Some(acct_protocol::ExitCode::ConfigOrArgError as i32)
            && reason
                .strip_prefix("error: ")
                .or_else(|| reason.strip_prefix("INVALID_ARGS: "))
                .unwrap_or(reason)
                .starts_with(legacy_flag);
        (reported || legacy).then(|| self.capability())
    }
    fn query(&self) -> QuotaQuery {
        match &self.account {
            Some(a) if a.provider == AccountProvider::Codex => QuotaQuery::Codex {
                alias: a.alias.clone(),
                scope: a.scope.unwrap_or(AccountScope::Desktop),
            },
            Some(a) => QuotaQuery::Agy {
                alias: a.alias.clone(),
            },
            None => QuotaQuery::MagpieGateways {
                gateways: self.magpie_urls.clone(),
            },
        }
    }
    fn same_group(&self, other: &Self) -> bool {
        same_node(&self.node, &other.node)
            && self
                .account
                .as_ref()
                .zip(other.account.as_ref())
                .is_some_and(|(a, b)| a.provider == b.provider && a.scope == b.scope)
    }
    fn limit(&self) -> usize {
        match self.account.as_ref().map(|a| a.provider) {
            Some(AccountProvider::Codex) => 4,
            Some(AccountProvider::Agy) => 2,
            None => 1,
        }
    }
}
fn configured_urls(status: &MagpieStatus) -> Vec<String> {
    if status.gateways.is_empty() {
        status.gateway.iter().cloned().collect()
    } else {
        status.gateways.iter().map(|g| g.url.clone()).collect()
    }
}
fn gateway_set(urls: &[String], node: &str) -> Option<std::collections::BTreeSet<String>> {
    let mut keys = std::collections::BTreeSet::new();
    for url in urls {
        if !keys.insert(super::gateway_key(url, node)?) {
            return None;
        }
    }
    Some(keys)
}
fn magpie_has_success(g: &acct_protocol::MagpieQuotaData) -> bool {
    (g.error.is_none() && g.quotas.iter().all(|q| q.error.is_none()))
        || g.quotas.iter().any(|q| q.error.is_none())
}
/// Called only for an exact-set validated response. Preserve old readings on failed
/// gateways/provider rows; no failed or unrequested observation becomes newly sampled.
fn merge_magpie(merged: &mut QuotaData, data: &QuotaData, target: &Target) -> bool {
    if merged.magpie_gateways.is_empty() {
        merged.magpie_gateways.extend(merged.magpie.take());
    }
    let mut changed = false;
    for gateway in &data.magpie_gateways {
        if !magpie_has_success(gateway) {
            continue;
        }
        let Some(key) = super::gateway_key(&gateway.gateway, &target.node.id) else {
            continue;
        };
        let old_index = merged.magpie_gateways.iter().position(|g| {
            super::gateway_key(&g.gateway, &target.node.id).as_deref() == Some(key.as_str())
        });
        let previous = old_index.map(|i| &merged.magpie_gateways[i]);
        let mut next = gateway.clone();
        for q in &mut next.quotas {
            if q.error.is_none() {
                continue;
            }
            let mut matching = previous
                .into_iter()
                .flat_map(|g| g.quotas.iter())
                .filter(|p| {
                    p.error.is_none()
                        && p.provider == q.provider
                        && p.name == q.name
                        && p.kind == q.kind
                        && p.plan == q.plan
                });
            if let Some(old) = matching.next() {
                if matching.next().is_none() {
                    *q = old.clone();
                }
            }
        }
        if let Some(i) = old_index {
            merged.magpie_gateways[i] = next;
        } else {
            merged.magpie_gateways.push(next);
        }
        changed = true;
    }
    merged.magpie = merged.magpie_gateways.first().cloned();
    changed
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadStatus {
    Queued,
    Reading,
    Ok,
    Cached,
    Failed,
    NotApplicable,
    Stale,
}
#[derive(Debug, Clone)]
pub(super) struct Read {
    pub target: Target,
    ticket: u64,
    pub state: ReadStatus,
    pub message: String,
    pub observation: Option<QuotaData>,
    stamp: Option<String>,
    snapshot_revision: u64,
    local_acct_bin: Option<PathBuf>,
    unsupported: Option<CapabilityFailure>,
}
impl Read {
    fn current_device(&self, model: &Model) -> bool {
        self.target.valid(model) && self.local_acct_bin == local_acct_bin(model, &self.target.node)
    }
    fn capability_current(&self, model: &Model) -> bool {
        self.state == ReadStatus::Failed
            && self.current_device(model)
            && self
                .unsupported
                .is_some_and(|failure| failure.revision == self.target.capability_revision(model))
    }
}
struct Job {
    rows: Vec<(Target, u64)>,
    pending: Pending<Reply>,
}
enum Reply {
    Single(Box<NodeCallOutcome<QuotaData>>),
    Batch(QuotaBatchResult),
}
#[derive(Default)]
pub(super) struct Queries {
    reads: BTreeMap<String, Read>,
    queue: VecDeque<Vec<(Target, u64)>>,
    running: Vec<Job>,
    sequence: u64,
    pub summary: Vec<String>,
}
impl Queries {
    pub fn waiting(&self) -> bool {
        !self.queue.is_empty()
    }
    pub fn needs_update(
        &self,
        node: &ManagedNode,
        model: &Model,
        capability: QuotaCapability,
    ) -> bool {
        self.reads.values().any(|read| {
            same_node(&read.target.node, node)
                && read.capability_current(model)
                && read
                    .unsupported
                    .is_some_and(|failure| failure.capability == capability)
        })
    }
    pub fn read(&self, target: &Target, model: &Model) -> Option<&Read> {
        self.reads.get(&target.key()).filter(|r| {
            r.current_device(model) && (r.unsupported.is_none() || r.capability_current(model))
        })
    }
    pub fn pending(&self, target: &Target, model: &Model) -> bool {
        self.read(target, model)
            .is_some_and(|r| matches!(r.state, ReadStatus::Queued | ReadStatus::Reading))
    }
    pub fn submit(&mut self, model: &mut Model, targets: Vec<Target>, batch: bool) {
        if model.demo {
            model.report("演示数据：不会调用真实 acct 或额度接口");
            return;
        }
        let mut groups: Vec<Vec<(Target, u64)>> = Vec::new();
        let mut selected = Vec::new();
        for target in targets {
            if !target.valid(model) || self.needs_update(&target.node, model, target.capability()) {
                continue;
            }
            let key = target.key();
            if selected.contains(&key) {
                continue;
            }
            selected.push(key.clone());
            if self.pending(&target, model) {
                continue;
            }
            self.sequence += 1;
            let observation = self
                .read(&target, model)
                .and_then(|r| r.observation.clone());
            self.reads.insert(
                key,
                Read {
                    target: target.clone(),
                    ticket: self.sequence,
                    state: ReadStatus::Queued,
                    message: "等待查询".into(),
                    observation,
                    stamp: None,
                    snapshot_revision: model.snapshot_revision(&target.node.id),
                    local_acct_bin: local_acct_bin(model, &target.node),
                    unsupported: None,
                },
            );
            let entry = (target, self.sequence);
            if batch {
                if let Some(group) = groups
                    .iter_mut()
                    .find(|group| group[0].0.same_group(&entry.0) && group.len() < entry.0.limit())
                {
                    group.push(entry);
                    continue;
                }
            }
            groups.push(vec![entry]);
        }
        self.queue.extend(groups);
        self.summary = selected;
    }
    pub fn retry(&mut self, model: &mut Model) {
        let targets = self
            .summary
            .iter()
            .filter_map(|key| self.reads.get(key))
            .filter(|r| {
                matches!(r.state, ReadStatus::Failed | ReadStatus::Cached)
                    && r.current_device(model)
                    && r.unsupported.is_none()
                    && !self.needs_update(&r.target.node, model, r.target.capability())
            })
            .map(|r| r.target.clone())
            .collect();
        self.submit(model, targets, true);
    }
    pub fn counts(&self) -> (usize, usize, usize, usize, usize, usize) {
        self.summary.iter().fold(
            (0, 0, 0, 0, 0, 0),
            |(pending, ok, cached, failed, na, stale), key| match self
                .reads
                .get(key)
                .map(|r| r.state)
            {
                Some(ReadStatus::Queued | ReadStatus::Reading) => {
                    (pending + 1, ok, cached, failed, na, stale)
                }
                Some(ReadStatus::Ok) => (pending, ok + 1, cached, failed, na, stale),
                Some(ReadStatus::Cached) => (pending, ok, cached + 1, failed, na, stale),
                Some(ReadStatus::Failed) => (pending, ok, cached, failed + 1, na, stale),
                Some(ReadStatus::NotApplicable) => (pending, ok, cached, failed, na + 1, stale),
                _ => (pending, ok, cached, failed, na, stale + 1),
            },
        )
    }
    pub fn forget(&mut self, node: &ManagedNode, row: &AccountEntry) {
        self.reads.retain(|_, r| {
            !(r.target.node.id == node.id
                && r.target.account.as_ref().is_some_and(|a| same_slot(a, row)))
        });
    }
    fn valid(&self, model: &Model, target: &Target, ticket: u64) -> bool {
        target.valid(model)
            && self
                .reads
                .get(&target.key())
                .is_some_and(|r| r.ticket == ticket && r.current_device(model))
    }
    fn fail(&mut self, model: &mut Model, target: &Target, ticket: u64, message: &str) {
        self.fail_with_capability(model, target, ticket, message, None);
    }
    fn fail_with_capability(
        &mut self,
        model: &mut Model,
        target: &Target,
        ticket: u64,
        message: &str,
        unsupported: Option<QuotaCapability>,
    ) {
        if !self.valid(model, target, ticket) {
            return;
        }
        if let Some(row) = &target.account {
            // Capability failures have their own scoped lifetime below. Do not
            // copy a sticky "update acct" error into the provider quota cache.
            model.note_quota_result(&target.node, row, unsupported.is_none().then_some(message));
        }
        if let Some(r) = self.reads.get_mut(&target.key()) {
            r.state = ReadStatus::Failed;
            r.unsupported = unsupported.map(|capability| CapabilityFailure {
                capability,
                revision: target.capability_revision(model),
            });
            if target.account.is_none() {
                r.observation = None;
            }
            r.message = message.to_owned();
            r.stamp = slot_stamp(model, target);
            r.snapshot_revision = model.snapshot_revision(&target.node.id);
        }
    }
    fn settle(
        &mut self,
        model: &mut Model,
        target: &Target,
        ticket: u64,
        outcome: NodeCallOutcome<QuotaData>,
    ) {
        if !self.valid(model, target, ticket) {
            if self
                .reads
                .get(&target.key())
                .is_some_and(|r| r.ticket == ticket)
                && model.node_matches(&target.node)
                && model
                    .snapshot(&target.node.id)
                    .is_some_and(|s| s.host != target.host)
            {
                let mut rejected = outcome;
                commands::reject_quota_context(&mut rejected);
                if let Some(snapshot) = model.snapshots.get_mut(&target.node.id) {
                    commands::merge_evidence(&mut snapshot.quota.evidence, rejected.evidence);
                }
            }
            return;
        }
        let mut outcome = outcome;
        if commands::quota_context_changed(target.host.as_ref(), &outcome.evidence)
            || commands::quota_context_changed(
                model
                    .snapshot(&target.node.id)
                    .and_then(|s| s.host.as_ref()),
                &outcome.evidence,
            )
        {
            commands::reject_quota_context(&mut outcome);
            if let Some(snapshot) = model.snapshots.get_mut(&target.node.id) {
                commands::merge_evidence(&mut snapshot.quota.evidence, outcome.evidence);
            }
            self.fail(
                model,
                target,
                ticket,
                "设备身份或版本在查询时发生变化；请刷新设备后再查询。",
            );
            model.refresh_node(&target.node.id);
            return;
        }
        let unsupported = target.rejected_capability(&outcome);
        if let Some(snapshot) = model
            .snapshots
            .get_mut(&target.node.id)
            .filter(|s| same_node(&s.node, &target.node))
        {
            commands::merge_evidence(&mut snapshot.quota.evidence, outcome.evidence.clone());
            commands::derived_evidence(
                &mut snapshot.quota.evidence,
                acct_transport::fleet::CallCertainty::Uncertain,
                acct_transport::fleet::CallStage::Aggregate,
            );
        }
        match selected_data(target, outcome) {
            Ok((data, kind, message)) => {
                // Only one validated, exact row is passed to the model's persistence gate.
                if kind == ReadStatus::Ok {
                    model.record_quota(&target.node, &data);
                }
                if let Some(row) = &target.account {
                    model.note_quota_result(
                        &target.node,
                        row,
                        if matches!(kind, ReadStatus::Failed | ReadStatus::Cached) {
                            Some(message)
                        } else {
                            None
                        },
                    );
                }
                if kind != ReadStatus::Failed || target.account.is_none() {
                    if let Some(snapshot) = model
                        .snapshots
                        .get_mut(&target.node.id)
                        .filter(|s| same_node(&s.node, &target.node))
                    {
                        let mut merged = snapshot.quota.data.clone().unwrap_or_default();
                        let changed = if let Some(account) = &target.account {
                            match account.provider {
                                AccountProvider::Codex => {
                                    merged.codex.retain(|q| {
                                        q.alias != account.alias || Some(q.scope) != account.scope
                                    });
                                    merged.codex.extend(data.codex.clone());
                                }
                                AccountProvider::Agy => {
                                    merged.agy.retain(|q| q.alias != account.alias);
                                    merged.agy.extend(data.agy.clone());
                                }
                            }
                            true
                        } else {
                            merge_magpie(&mut merged, &data, target)
                        };
                        if changed {
                            snapshot.quota.data = Some(merged);
                            snapshot.quota.ok = true;
                            snapshot.quota.error = None;
                            snapshot.quota.exit_code = None;
                        }
                    }
                }
                // The view receives only the raw observation from this call, not old values.
                if let Some(r) = self.reads.get_mut(&target.key()) {
                    r.state = kind;
                    r.unsupported = None;
                    r.message = message.into();
                    r.observation = Some(data);
                    r.stamp = slot_stamp(model, target);
                    r.snapshot_revision = model.snapshot_revision(&target.node.id);
                }
            }
            Err(message) => self.fail_with_capability(model, target, ticket, message, unsupported),
        }
    }
    pub fn update(&mut self, model: &mut Model) {
        for read in self.reads.values_mut() {
            let lost_observation = matches!(read.state, ReadStatus::Ok | ReadStatus::Cached)
                && read.target.account.as_ref().is_some_and(|a| {
                    !model
                        .snapshot(&read.target.node.id)
                        .and_then(|s| s.quota.data.as_ref())
                        .is_some_and(|d| match a.provider {
                            AccountProvider::Codex => d
                                .codex
                                .iter()
                                .any(|q| q.alias == a.alias && Some(q.scope) == a.scope),
                            AccountProvider::Agy => d.agy.iter().any(|q| q.alias == a.alias),
                        })
                });
            let superseded = read.target.account.is_some()
                && matches!(
                    read.state,
                    ReadStatus::Ok
                        | ReadStatus::Cached
                        | ReadStatus::Failed
                        | ReadStatus::NotApplicable
                )
                && read.stamp != slot_stamp(model, &read.target);
            let outdated_capability = read.unsupported.is_some() && !read.capability_current(model);
            if !read.current_device(model) || lost_observation || superseded || outdated_capability
            {
                read.state = ReadStatus::Stale;
                read.unsupported = None;
                read.observation = None;
                read.message = "账号、设备或额度读数已变更".into();
            } else if read.target.account.is_none()
                && matches!(
                    read.state,
                    ReadStatus::Ok | ReadStatus::Failed | ReadStatus::Cached
                )
                && read.snapshot_revision != model.snapshot_revision(&read.target.node.id)
            {
                // A same-URL status refresh cannot prove the Magpie credential route.
                // The model retains previous in-memory readings for that node only.
                if read.observation.is_some() {
                    read.state = ReadStatus::Cached;
                    read.message = "设备状态已刷新；网关上次读数仅供参考".into();
                    read.observation = None;
                }
                read.snapshot_revision = model.snapshot_revision(&read.target.node.id);
            }
        }
        let mut i = 0;
        while i < self.running.len() {
            let Some(result) = self.running[i].pending.poll() else {
                i += 1;
                continue;
            };
            let job = self.running.remove(i);
            match result {
                Ok(Reply::Single(outcome)) => {
                    let (target, ticket) = &job.rows[0];
                    self.settle(model, target, *ticket, *outcome);
                }
                Ok(Reply::Batch(QuotaBatchResult::RequiresSingle)) => {
                    // The backend explicitly made no acct calls. Recheck each future single ticket.
                    for (target, ticket) in job.rows.into_iter().rev() {
                        if self.valid(model, &target, ticket) {
                            if let Some(r) = self.reads.get_mut(&target.key()) {
                                r.state = ReadStatus::Queued;
                                r.message = "等待单项查询".into();
                            }
                            self.queue.push_front(vec![(target, ticket)]);
                        }
                    }
                }
                Ok(Reply::Batch(QuotaBatchResult::Rows { mut rows })) => {
                    for (target, ticket) in job.rows {
                        let alias = &target.account.as_ref().expect("batch account").alias;
                        if rows.iter().filter(|r| &r.alias == alias).count() != 1 {
                            self.fail(model, &target, ticket, "额度回执缺失或重复");
                            continue;
                        }
                        let index = rows.iter().position(|r| &r.alias == alias).unwrap();
                        self.settle(model, &target, ticket, rows.swap_remove(index).outcome);
                    }
                }
                Err(_) => {
                    for (target, ticket) in job.rows {
                        self.fail(
                            model,
                            &target,
                            ticket,
                            "额度查询未完成，请检查设备连接后重试",
                        );
                    }
                }
            }
        }
        while self.running.len() < 3 {
            let Some(position) = self.queue.iter().position(|group| {
                !group.iter().any(|(t, k)| self.valid(model, t, *k))
                    || !model.busy(Some(&group[0].0.node.id))
            }) else {
                break;
            };
            let rows = self
                .queue
                .remove(position)
                .unwrap()
                .into_iter()
                .filter(|(t, k)| self.valid(model, t, *k))
                .collect::<Vec<_>>();
            if rows.is_empty() {
                continue;
            }
            let target = rows[0].0.clone();
            if self.needs_update(&target.node, model, target.capability()) {
                // Do not create a new feature-rejection receipt for rows that
                // never ran. The actual rejecting call is the only evidence.
                for (target, _) in rows {
                    if let Some(read) = self.reads.get_mut(&target.key()) {
                        read.state = ReadStatus::Stale;
                        read.message = "当前版本不支持此查询，未发送请求".into();
                        read.observation = None;
                    }
                }
                continue;
            }
            let batch = if rows.len() > 1 {
                let aliases = rows
                    .iter()
                    .map(|(t, _)| t.account.as_ref().unwrap().alias.clone())
                    .collect();
                let a = target.account.as_ref().unwrap();
                Some(match a.provider {
                    AccountProvider::Codex => QuotaBatchQuery::Codex {
                        aliases,
                        scope: a.scope.unwrap_or(AccountScope::Desktop),
                    },
                    AccountProvider::Agy => QuotaBatchQuery::Agy { aliases },
                })
            } else {
                None
            };
            let id = target.node.id.clone();
            let node = target.node.clone();
            let query = target.query();
            match model.spawn(Some(&id), move || {
                if let Some(batch) = batch {
                    commands::query_quota_batch(node, batch).map(Reply::Batch)
                } else {
                    commands::query_quota(node, query)
                        .map(|outcome| Reply::Single(Box::new(outcome)))
                }
            }) {
                Ok(pending) => {
                    for (target, ticket) in &rows {
                        if self.valid(model, target, *ticket) {
                            if let Some(r) = self.reads.get_mut(&target.key()) {
                                r.state = ReadStatus::Reading;
                                r.message = "正在查询".into();
                            }
                        }
                    }
                    self.running.push(Job { rows, pending });
                }
                Err(_) => {
                    for (target, ticket) in rows {
                        self.fail(model, &target, ticket, "设备正在操作或查询无法启动");
                    }
                }
            }
        }
    }
}
fn slot_stamp(model: &Model, target: &Target) -> Option<String> {
    let a = target.account.as_ref()?;
    let data = model.snapshot(&target.node.id)?.quota.data.as_ref()?;
    match a.provider {
        AccountProvider::Codex => data
            .codex
            .iter()
            .find(|q| q.alias == a.alias && Some(q.scope) == a.scope)
            .map(|q| format!("{:?}|{:?}|{:?}", q.snapshot_at, q.source, q.windows)),
        AccountProvider::Agy => data
            .agy
            .iter()
            .find(|q| q.alias == a.alias)
            .map(|q| format!("{:?}|{:?}|{:?}", q.snapshot_at, q.source, q.buckets)),
    }
}
pub(super) fn percentage(window: Option<&QuotaWindow>) -> Option<f64> {
    window
        .map(|w| w.remaining_pct)
        .filter(|p| p.is_finite() && (0.0..=100.0).contains(p))
}
fn agy_error_info(e: &acct_protocol::ErrorInfo) -> &'static str {
    if crate::model::shared_login_quota_unsafe(e) {
        crate::model::AGY_SHARED_UNSAFE
    } else {
        agy_quota_error(Some(&e.code))
    }
}
fn agy_quota_error(raw: Option<&str>) -> &'static str {
    if raw.is_some_and(crate::model::preflight_error) {
        crate::model::AGY_QUOTA_PREFLIGHT
    } else {
        fixed_error(raw)
    }
}
fn selected_data(
    target: &Target,
    reply: NodeCallOutcome<QuotaData>,
) -> Result<(QuotaData, ReadStatus, &'static str), &'static str> {
    let Some(mut data) = reply.data else {
        return Err(
            if target
                .account
                .as_ref()
                .is_some_and(|r| r.provider == AccountProvider::Agy)
            {
                agy_quota_error(reply.error.as_deref())
            } else {
                fixed_error(reply.error.as_deref())
            },
        );
    };
    let Some(account) = &target.account else {
        let Some(requested) = gateway_set(target.magpie_urls(), &target.node.id) else {
            return Err("未能核对待查询的网关地址");
        };
        // The legacy primary is a projection of the first actual gateway, not a second observation.
        let urls = data
            .magpie_gateways
            .iter()
            .map(|g| g.gateway.clone())
            .collect::<Vec<_>>();
        if requested.is_empty()
            || gateway_set(&urls, &target.node.id).as_ref() != Some(&requested)
            || data
                .magpie
                .as_ref()
                .is_some_and(|g| data.magpie_gateways.first() != Some(g))
        {
            return Err(if !reply.ok {
                fixed_error(reply.error.as_deref())
            } else {
                "网关回执与所选网关不符"
            });
        }
        if !data.codex.is_empty()
            || !data.agy.is_empty()
            || data.codex_error.is_some()
            || data.agy_error.is_some()
        {
            return Err("网关回执包含非目标账号数据");
        }
        let partial = reply.exit_code == Some(acct_protocol::ExitCode::PartialFailure as i32)
            && reply
                .error
                .as_deref()
                .is_some_and(|e| e.split(':').next() == Some("PARTIAL_FAILURE"));
        let has_success = data.magpie_gateways.iter().any(magpie_has_success);
        if (!reply.ok && has_success && !partial) || (reply.ok && reply.exit_code != Some(0)) {
            return Err("网关回执与执行结果不一致，未采用新读数");
        }
        let problems = data
            .magpie_gateways
            .iter()
            .any(|g| g.error.is_some() || g.quotas.iter().any(|q| q.error.is_some()));
        if !reply.ok || problems {
            return Ok((
                data,
                ReadStatus::Failed,
                if has_success {
                    "部分网关读取失败；成功项已更新，失败项旧读数仅供参考"
                } else {
                    "网关读取失败；上次读数仅供参考"
                },
            ));
        }
        return Ok((data, ReadStatus::Ok, "已刷新"));
    };
    if account.provider == AccountProvider::Codex {
        if let Some(e) = data.codex_error.take() {
            return Err(fixed_error_info(&e));
        }
        if data.codex.len() != 1
            || !data.agy.is_empty()
            || data.agy_error.is_some()
            || data.magpie.is_some()
            || !data.magpie_gateways.is_empty()
        {
            return Err("额度回执与所选账号不符");
        }
        let row = &data.codex[0];
        if row.alias != account.alias || Some(row.scope) != account.scope {
            return Err("额度回执与所选账号不符");
        }
        if let Some(e) = &row.error {
            return Err(fixed_error_info(e));
        }
        let row = exact_codex_reading(account, &data)?.ok_or("额度回执与所选账号不符")?;
        let cached = row.source == CodexQuotaSource::RolloutCache;
        if !reply.ok && !cached {
            return Err(fixed_error(reply.error.as_deref()));
        }
        if row.ordinary_usage_allowed != Some(false)
            && percentage(row.windows.five_hour.as_ref()).is_none()
            && percentage(row.windows.seven_day.as_ref()).is_none()
            && row.rate_limit_reset_credits.is_none()
        {
            return Err("没有可用额度读数");
        }
        data.magpie = None;
        data.magpie_gateways.clear();
        Ok((
            data,
            if cached {
                ReadStatus::Cached
            } else {
                ReadStatus::Ok
            },
            if cached {
                "实时读取失败，仅缓存"
            } else {
                "已刷新"
            },
        ))
    } else {
        if let Some(e) = data.agy_error.take() {
            return Err(agy_error_info(&e));
        }
        if data.agy.len() != 1
            || !data.codex.is_empty()
            || data.codex_error.is_some()
            || data.magpie.is_some()
            || !data.magpie_gateways.is_empty()
            || data.agy[0].alias != account.alias
        {
            return Err("额度回执与所选账号不符");
        }
        let row = &data.agy[0];
        if let Some(e) = &row.error {
            return Err(agy_error_info(e));
        }
        if !reply.ok {
            return Err(agy_quota_error(reply.error.as_deref()));
        }
        if !crate::quota_history::agy_receipt_matches(account, row) {
            return Err("未能确认账号身份或凭据路由，请刷新状态");
        }
        if row.source == AgyQuotaSource::ProjectBilling {
            return Ok((
                data,
                ReadStatus::NotApplicable,
                "GCP 按项目计费，订阅额度不适用",
            ));
        }
        if [
            &row.buckets.gemini_5h,
            &row.buckets.gemini_weekly,
            &row.buckets.third_party_5h,
            &row.buckets.third_party_weekly,
        ]
        .iter()
        .all(|w| percentage(w.as_ref()).is_none())
        {
            return Err("没有可用额度读数");
        }
        data.magpie = None;
        data.magpie_gateways.clear();
        Ok((data, ReadStatus::Ok, "已刷新"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn begin_read(queries: &mut Queries, model: &Model, target: &Target) {
        queries.reads.insert(
            target.key(),
            Read {
                target: target.clone(),
                ticket: 1,
                state: ReadStatus::Reading,
                message: String::new(),
                observation: None,
                stamp: None,
                snapshot_revision: model.snapshot_revision(&target.node.id),
                local_acct_bin: local_acct_bin(model, &target.node),
                unsupported: None,
            },
        );
    }

    #[test]
    fn manual_quota_same_labels_different_context_keeps_prior_data() {
        let mut model = Model::new(true);
        let node = model.nodes[0].clone();
        let snapshot = model.snapshots.get_mut(&node.id).unwrap();
        snapshot.host.as_mut().unwrap().evidence = Some(acct_protocol::HostEvidence {
            acct_version: "0.4.0".into(),
            instance_context: Some("a".repeat(64)),
            principal_context: Some("c".repeat(64)),
        });
        let row = accounts(snapshot)
            .iter()
            .find(|r| {
                r.provider == AccountProvider::Codex && r.scope == Some(AccountScope::Headless)
            })
            .unwrap()
            .clone();
        let target = Target::account(&node, snapshot, &row);
        let prior = snapshot.quota.data.clone();
        let mut wrong = snapshot.host.as_ref().unwrap().clone();
        wrong.evidence.as_mut().unwrap().instance_context = Some("b".repeat(64));
        let actual = acct_transport::fleet::CallEvidence {
            source: acct_transport::fleet::CallSource::Actual,
            certainty: acct_transport::fleet::CallCertainty::ConfirmedSuccess,
            stage: acct_transport::fleet::CallStage::Response,
            command: Some("quota".into()),
            host: Some(wrong),
            generated_at: None,
            received_at: None,
            exit_code: Some(0),
            error: None,
            warnings: vec![],
        };
        let mut queries = Queries::default();
        begin_read(&mut queries, &model, &target);
        queries.settle(
            &mut model,
            &target,
            1,
            NodeCallOutcome {
                evidence: vec![actual.clone()],
                ok: true,
                data: Some(QuotaData::default()),
                error: None,
                exit_code: Some(0),
            },
        );
        let snapshot = model.snapshot(&node.id).unwrap();
        assert_eq!(snapshot.quota.data, prior);
        assert!(snapshot.quota.evidence.contains(&actual));
        assert_eq!(
            snapshot.quota.evidence.last().unwrap().stage,
            acct_transport::fleet::CallStage::Boundary
        );
    }

    #[test]
    fn capability_rejection_is_feature_specific_and_expires_on_a_confirmed_refresh() {
        let mut model = Model::new(true);
        let node = model.nodes[0].clone();
        let gateway = "https://gateway.example.test/v1";
        model
            .snapshots
            .get_mut(&node.id)
            .unwrap()
            .status
            .data
            .as_mut()
            .unwrap()
            .providers
            .magpie = MagpieStatus {
            configured: Some(true),
            gateway: Some(gateway.into()),
            gateways: vec![],
            error: None,
        };
        let snapshot = model.snapshot(&node.id).unwrap();
        let agy = accounts(snapshot)
            .iter()
            .find(|r| r.provider == AccountProvider::Agy && !r.active)
            .unwrap();
        let account = Target::account(&node, snapshot, agy);
        let magpie = Target::magpie(&node, snapshot);
        assert!(account.valid(&model) && magpie.valid(&model));
        let mut queries = Queries::default();
        begin_read(&mut queries, &model, &magpie);
        queries.settle(
            &mut model,
            &magpie,
            1,
            NodeCallOutcome::failure("此设备上的 acct 不支持按网关查额，请更新至 0.4.0 或更高版本"),
        );
        assert!(queries.needs_update(&node, &model, QuotaCapability::GatewayFilter));
        assert!(!queries.needs_update(&node, &model, QuotaCapability::DirectAccounts));
        begin_read(&mut queries, &model, &account);
        queries.settle(
            &mut model,
            &account,
            1,
            NodeCallOutcome::failure(
                "invalid target: 此设备上的 acct 不支持直接查额，请更新至 0.4.0 或更高版本",
            ),
        );
        assert!(queries.needs_update(&node, &model, QuotaCapability::DirectAccounts));
        assert!(model
            .quota_issue(&node, account.account.as_ref().unwrap())
            .is_none());
        // A confirmed full re-read permits a new explicit capability probe even
        // if a repaired/reinstalled binary has the same advertised version.
        let fresh = model.snapshot(&node.id).unwrap().clone();
        assert!(model.accept_confirmed_import_snapshot(&node, Ok(fresh)));
        assert!(!queries.needs_update(&node, &model, QuotaCapability::GatewayFilter));
        assert!(!queries.needs_update(&node, &model, QuotaCapability::DirectAccounts));
        queries.update(&mut model);
        assert_eq!(queries.reads[&account.key()].state, ReadStatus::Stale);
        assert_eq!(queries.reads[&magpie.key()].state, ReadStatus::Stale);
    }

    #[test]
    fn capability_proof_does_not_follow_an_in_place_version_or_program_change() {
        let mut model = Model::new(true);
        let node = model.nodes[0].clone();
        let snapshot = model.snapshot(&node.id).unwrap();
        let codex = accounts(snapshot)
            .iter()
            .find(|r| r.provider == AccountProvider::Codex)
            .unwrap();
        let target = Target::account(&node, snapshot, codex);
        let mut queries = Queries::default();
        begin_read(&mut queries, &model, &target);
        let rejected = NodeCallOutcome {
            evidence: Vec::new(),
            ok: false,
            data: None,
            error: Some("INVALID_ARGS: unexpected argument '--direct'".into()),
            exit_code: Some(acct_protocol::ExitCode::ConfigOrArgError as i32),
        };
        assert_eq!(
            target.rejected_capability(&rejected),
            Some(QuotaCapability::DirectAccounts)
        );
        queries.settle(&mut model, &target, 1, rejected);
        assert!(queries.needs_update(&node, &model, QuotaCapability::DirectAccounts));
        // Simulate a newly observed version without changing the node, profile,
        // account, host, the account's quota, or even the revision. The fixture
        // version follows the package version and must not hardcode the next one.
        let mut next = semver::Version::parse(target.cli_version.as_deref().unwrap()).unwrap();
        next.patch += 1;
        model
            .snapshots
            .get_mut(&node.id)
            .unwrap()
            .status
            .data
            .as_mut()
            .unwrap()
            .cli_version = Some(next.to_string());
        assert!(!queries.needs_update(&node, &model, QuotaCapability::DirectAccounts));
        assert!(!target.valid(&model));
        model
            .snapshots
            .get_mut(&node.id)
            .unwrap()
            .status
            .data
            .as_mut()
            .unwrap()
            .cli_version = target.cli_version.clone();
        assert!(queries.needs_update(&node, &model, QuotaCapability::DirectAccounts));
        if node.target == acct_transport::NodeTarget::Local {
            model.preferences.local_acct_bin = Some("other-fixture-acct".into());
            assert!(!queries.needs_update(&node, &model, QuotaCapability::DirectAccounts));
        }
    }

    #[test]
    fn provider_failure_or_wrong_flag_cannot_register_a_device_capability_failure() {
        let model = Model::new(true);
        let node = model.nodes[0].clone();
        let snapshot = model.snapshot(&node.id).unwrap();
        let codex = accounts(snapshot)
            .iter()
            .find(|r| r.provider == AccountProvider::Codex)
            .unwrap();
        let target = Target::account(&node, snapshot, codex);
        let wrong_flag = NodeCallOutcome {
            evidence: Vec::new(),
            ok: false,
            data: None,
            error: Some("INVALID_ARGS: unexpected argument '--gateway'".into()),
            exit_code: Some(acct_protocol::ExitCode::ConfigOrArgError as i32),
        };
        assert!(target.rejected_capability(&wrong_flag).is_none());
        let provider_error =
            NodeCallOutcome::failure("QUOTA_FORBIDDEN: provider does not support account route");
        assert!(target.rejected_capability(&provider_error).is_none());
        let partial = NodeCallOutcome {
            evidence: Vec::new(),
            ok: false,
            data: Some(QuotaData::default()),
            error: Some("INVALID_ARGS: unexpected argument '--direct'".into()),
            exit_code: Some(acct_protocol::ExitCode::ConfigOrArgError as i32),
        };
        assert!(target.rejected_capability(&partial).is_none());
    }

    #[test]
    fn zero_is_not_missing_and_duplicate_receipts_are_rejected() {
        let window: QuotaWindow = serde_json::from_value(
            json!({"remaining_pct":0.0,"reset_at":null,"reset_in_secs":null}),
        )
        .unwrap();
        assert_eq!(percentage(Some(&window)), Some(0.0));
        let account:AccountEntry=serde_json::from_value(json!({"provider":"agy","alias":"slot","scope":null,"codex_home":null,"email":null,"active":true})).unwrap();
        let target = Target {
            node: ManagedNode::new("fixture", "fixture", acct_transport::NodeTarget::Local),
            host: None,
            cli_version: None,
            account: Some(account),
            magpie: None,
            magpie_urls: vec![],
        };
        let data: QuotaData =
            serde_json::from_value(json!({"codex":[],"agy":[],"magpie":null})).unwrap();
        assert!(selected_data(
            &target,
            NodeCallOutcome {
                evidence: Vec::new(),
                ok: true,
                data: Some(data),
                error: None,
                exit_code: Some(0)
            }
        )
        .is_err());
    }
    fn successful(data: QuotaData) -> NodeCallOutcome<QuotaData> {
        NodeCallOutcome {
            evidence: Vec::new(),
            ok: true,
            data: Some(data),
            error: None,
            exit_code: Some(0),
        }
    }
    #[test]
    fn agy_manual_requires_exact_identity_and_accepts_true_zero_or_project() {
        let model = Model::new(true);
        let snap = model.snapshot(&model.nodes[0].id).unwrap();
        let Some(acct_protocol::AccountsData::List(list)) = &snap.accounts.data else {
            panic!("fixture")
        };
        for account in list
            .accounts
            .iter()
            .filter(|a| a.provider == AccountProvider::Agy)
        {
            let target = Target::account(&snap.node, snap, account);
            let mut q = snap
                .quota
                .data
                .as_ref()
                .unwrap()
                .agy
                .iter()
                .find(|q| q.alias == account.alias)
                .unwrap()
                .clone();
            q.buckets = Default::default();
            q.buckets.gemini_5h = Some(QuotaWindow {
                remaining_pct: 0.0,
                reset_at: None,
                reset_in_secs: None,
            });
            let mut data = QuotaData {
                agy: vec![q.clone()],
                ..Default::default()
            };
            assert_eq!(
                selected_data(&target, successful(data.clone())).unwrap().1,
                ReadStatus::Ok
            );
            data.agy[0].quota_identity = None;
            assert!(selected_data(&target, successful(data.clone())).is_err());
            data.agy[0] = q.clone();
            data.agy[0].active = !q.active;
            assert!(selected_data(&target, successful(data.clone())).is_err());
            data.agy[0] = q.clone();
            data.agy[0].location = Some("wrong".into());
            assert!(selected_data(&target, successful(data.clone())).is_err());
            data.agy[0] = q.clone();
            data.agy[0].buckets = Default::default();
            assert!(selected_data(&target, successful(data.clone())).is_err());
            data.agy[0].source = AgyQuotaSource::ProjectBilling;
            assert_eq!(
                selected_data(&target, successful(data)).unwrap().1,
                ReadStatus::NotApplicable
            );
        }
    }
    #[test]
    fn targeted_magpie_requires_exact_set_and_preserves_unrequested_gateways() {
        let mut model = Model::new(true);
        let node = model.nodes[0].clone();
        let a = "https://one.example.test/v1";
        let b = "https://two.example.test/v1";
        let g = |url: &str| acct_protocol::MagpieQuotaData {
            gateway: url.into(),
            ..Default::default()
        };
        let snap = model.snapshots.get_mut(&node.id).unwrap();
        snap.status.data.as_mut().unwrap().providers.magpie = MagpieStatus {
            configured: Some(true),
            gateway: Some(a.into()),
            gateways: vec![
                acct_protocol::MagpieGatewayRef {
                    url: a.into(),
                    name: None,
                },
                acct_protocol::MagpieGatewayRef {
                    url: b.into(),
                    name: None,
                },
            ],
            error: None,
        };
        let target = Target::magpie_gateways(&node, snap, vec![a.into()]);
        assert!(target.valid(&model));
        let response = QuotaData {
            magpie: Some(g(a)),
            magpie_gateways: vec![g(a)],
            ..Default::default()
        };
        assert_eq!(
            selected_data(&target, successful(response.clone()))
                .unwrap()
                .1,
            ReadStatus::Ok
        );
        let mut extra = response.clone();
        extra.magpie_gateways.push(g(b));
        assert!(selected_data(&target, successful(extra)).is_err());
        let mut duplicate = response.clone();
        duplicate.magpie_gateways.push(g(a));
        assert!(selected_data(&target, successful(duplicate)).is_err());
        let mut wrong_projection = response.clone();
        wrong_projection.magpie = Some(g(b));
        assert!(selected_data(&target, successful(wrong_projection)).is_err());
        let mut empty = response.clone();
        empty.magpie_gateways.clear();
        assert!(selected_data(&target, successful(empty)).is_err());
        let mut merged = QuotaData {
            magpie: Some(g(b)),
            magpie_gateways: vec![g(b)],
            ..Default::default()
        };
        merge_magpie(&mut merged, &response, &target);
        assert_eq!(merged.magpie_gateways, vec![g(b), g(a)]);
    }
    #[test]
    fn partial_magpie_commits_only_confirmed_rows_without_relabeling_old_samples() {
        let mut model = Model::new(true);
        let node = model.nodes[0].clone();
        let [a, b, c] = [
            "https://a.example.test/v1",
            "https://b.example.test/v1",
            "https://c.example.test/v1",
        ];
        let err = || acct_protocol::ErrorInfo {
            code: "QUOTA_NETWORK".into(),
            message: "fixture".into(),
            details: None,
        };
        let quota = |name: &str, at: &str, failed: bool| acct_protocol::MagpieProviderQuota {
            provider: "fixture".into(),
            name: name.into(),
            kind: "subscription".into(),
            plan: None,
            read_at: Some(at.into()),
            windows: vec![],
            error: failed.then(err),
        };
        let gateway = |url: &str, quotas: Vec<acct_protocol::MagpieProviderQuota>, failed: bool| {
            acct_protocol::MagpieQuotaData {
                gateway: url.into(),
                quotas,
                error: failed.then(err),
                ..Default::default()
            }
        };
        let snap = model.snapshots.get_mut(&node.id).unwrap();
        snap.status.data.as_mut().unwrap().providers.magpie = MagpieStatus {
            configured: Some(true),
            gateway: Some(a.into()),
            error: None,
            gateways: [a, b, c]
                .iter()
                .map(|url| acct_protocol::MagpieGatewayRef {
                    url: (*url).into(),
                    name: None,
                })
                .collect(),
        };
        let old_a = gateway(
            a,
            vec![
                quota("new", "2026-12-26T00:00:00Z", false),
                quota("old", "2026-12-26T01:00:00Z", false),
            ],
            false,
        );
        let old_b = gateway(
            b,
            vec![quota("prior", "2026-12-26T02:00:00Z", false)],
            false,
        );
        let old_c = gateway(
            c,
            vec![quota("untouched", "2026-12-26T03:00:00Z", false)],
            false,
        );
        let previous = snap.quota.data.as_mut().unwrap();
        previous.magpie = Some(old_a.clone());
        previous.magpie_gateways = vec![old_a, old_b.clone(), old_c.clone()];
        let target = Target::magpie_gateways(&node, snap, vec![a.into(), b.into()]);
        let fetched_a = gateway(
            a,
            vec![
                quota("new", "2026-12-27T00:00:00Z", false),
                quota("old", "2026-12-27T00:00:00Z", true),
            ],
            false,
        );
        let failed_b = gateway(b, vec![], true);
        let response = QuotaData {
            magpie: Some(fetched_a.clone()),
            magpie_gateways: vec![fetched_a.clone(), failed_b.clone()],
            ..Default::default()
        };
        let mut queries = Queries::default();
        queries.reads.insert(
            target.key(),
            Read {
                target: target.clone(),
                ticket: 1,
                state: ReadStatus::Reading,
                message: String::new(),
                observation: None,
                stamp: None,
                snapshot_revision: model.snapshot_revision(&node.id),
                local_acct_bin: local_acct_bin(&model, &node),
                unsupported: None,
            },
        );
        queries.settle(
            &mut model,
            &target,
            1,
            NodeCallOutcome {
                evidence: Vec::new(),
                ok: false,
                data: Some(response.clone()),
                error: Some("PARTIAL_FAILURE: fixture".into()),
                exit_code: Some(acct_protocol::ExitCode::PartialFailure as i32),
            },
        );
        let read = queries.read(&target, &model).unwrap();
        assert_eq!(read.state, ReadStatus::Failed);
        assert_eq!(read.observation.as_ref(), Some(&response)); // actual current failure is not hidden
        let rows = &model
            .snapshot(&node.id)
            .unwrap()
            .quota
            .data
            .as_ref()
            .unwrap()
            .magpie_gateways;
        assert_eq!(
            rows[0].quotas[0].read_at.as_deref(),
            Some("2026-12-27T00:00:00Z")
        );
        assert_eq!(
            rows[0].quotas[1].read_at.as_deref(),
            Some("2026-12-26T01:00:00Z")
        );
        assert_eq!(&rows[1], &old_b);
        assert_eq!(&rows[2], &old_c);
        assert!(selected_data(
            &target,
            NodeCallOutcome {
                evidence: Vec::new(),
                ok: false,
                data: Some(response),
                error: Some("IO_ERROR: fixture".into()),
                exit_code: Some(1)
            }
        )
        .is_err());
    }
    fn reset_fixture(summary: serde_json::Value, source: &str) -> CodexQuotaEntry {
        serde_json::from_value(json!({"alias":"mine","scope":"headless","codex_home":"synthetic",
            "quota_identity":"fixture-identity","source":source,"snapshot_at":"2026-12-28T01:02:03Z",
            "rate_limit_reset_credits":summary,"windows":{"5h":null,"7d":null}})).unwrap()
    }

    #[test]
    fn reset_card_unknown_zero_partial_failure_and_historical_states_are_distinct() {
        let (title, body) =
            reset_card_lines(&reset_fixture(serde_json::Value::Null, "live_rpc"), false);
        assert!(title.contains("次数未知") && title.contains("原生未提供"));
        assert!(body.is_empty());
        let zero = reset_fixture(json!({"available_count":0,"credits":[]}), "live_http");
        assert!(reset_card_lines(&zero, false).0.contains("0 次可用"));
        let cached = reset_fixture(json!({"available_count":2,"credits":null}), "live_http");
        let (title, body) = reset_card_lines(&cached, true);
        assert!(title.contains("上次 2 次可用"));
        assert!(body.join(" ").contains("历史记录只保存当时"));
        assert!(!body.join(" ").contains("本次仅确认"));
        let (title, body) = reset_card_lines(&cached, false);
        assert!(title.contains("2 次可用") && !title.contains("上次"));
        assert!(body.join(" ").contains("未提供逐卡类型及到期时间"));
        let partial = reset_fixture(
            json!({"available_count":3,"credits":[{"name":"Full reset (Weekly + 5 hr)","status":"available","reset_type":"codex_rate_limits","expires_at":"2027-01-15T08:00:00Z"}],
          "details_error":{"code":"QUOTA_FORBIDDEN","message":"do-not-show raw response","details":{"http_status":403}}}),
            "live_http",
        );
        let (_, body) = reset_card_lines(&partial, false);
        let body = body.join(" ");
        assert!(
            body.contains("完整重置（7 天 + 5 小时）")
                && body.contains("2027-01-15")
                && body.contains("还有 2 次")
                && body.contains("403")
        );
        assert!(!body.contains("do-not-show"));
    }

    #[test]
    fn reset_cards_are_rendered_immediately_in_cpui_without_opening_an_overlay() {
        use cpui::{App, Ui};
        use cpui_test::{Harness, Role, Setup};
        struct View(CodexQuotaEntry);
        impl App for View {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                render_reset_cards(ui, &self.0, false);
            }
        }
        let data = reset_fixture(
            json!({"available_count":2,"total_earned_count":6,"details_snapshot_at":"2026-12-28T01:05:00Z","credits":[
                {"name":"Full reset (Weekly + 5 hr)","description":"Ready to redeem","reset_type":"codex_rate_limits","status":"available","granted_at":"2026-12-27T00:00:00Z","expires_at":"2027-01-27T00:00:00Z"},
                {"name":"","reset_type":"codex_rate_limits","status":"available","expires_at":null,"expiry_status":"never"}
            ]}),
            "live_http",
        );
        let mut h = Harness::with(Setup::new().size(640, 350), View(data));
        h.frame();
        let labels = h.all(Role::Label);
        let text = labels
            .iter()
            .filter_map(|n| n.name())
            .collect::<Vec<_>>()
            .join(" ");
        for fragment in [
            "2 次可用",
            "累计获得 6 次",
            "ChatGPT 重置卡明细接口",
            "完整重置（7 天 + 5 小时）",
            "2027-01-",
            "获得时间",
            "可兑换",
            "无到期期限",
        ] {
            assert!(text.contains(fragment), "Missing {fragment} in {text}");
        }
        assert!(!text.contains("部分明细未返回"));
    }

    #[test]
    fn banked_receipt_is_not_discarded_when_ordinary_windows_are_unavailable() {
        let account:AccountEntry=serde_json::from_value(json!({"provider":"codex","alias":"mine","scope":"headless","codex_home":"synthetic","email":null,"active":false,"quota_identity":"fixture-identity"})).unwrap();
        let target = Target {
            node: ManagedNode::new("fixture", "fixture", acct_transport::NodeTarget::Local),
            host: None,
            cli_version: None,
            account: Some(account),
            magpie: None,
            magpie_urls: vec![],
        };
        let row = reset_fixture(json!({"available_count":1,"credits":null}), "live_http");
        let reply = successful(QuotaData {
            codex: vec![row],
            ..Default::default()
        });
        let (data, _, _) = selected_data(&target, reply).unwrap();
        assert_eq!(
            data.codex[0]
                .rate_limit_reset_credits
                .as_ref()
                .unwrap()
                .available_count,
            1
        );
    }
    #[test]
    fn codex_reset_cards_require_exact_nonempty_unique_identity_at_ingestion_and_render() {
        use cpui::{App, Ui};
        use cpui_test::{Harness, Role, Setup};
        struct View {
            account: AccountEntry,
            data: QuotaData,
        }
        impl App for View {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                super::super::quota_windows(ui, &self.account, Some(&self.data), false);
            }
        }
        let account: AccountEntry = serde_json::from_value(
            json!({"provider":"codex","alias":"mine","scope":"headless","active":false,
            "quota_identity":"fixture-identity","codex_home":"synthetic","email":null}),
        )
        .unwrap();
        let row = reset_fixture(json!({"available_count":1,"credits":null}), "live_http");
        let original = QuotaData {
            codex: vec![row.clone()],
            ..Default::default()
        };
        let check = |account: AccountEntry, data: QuotaData, expected: bool| {
            let target = Target {
                node: ManagedNode::new("fixture", "fixture", acct_transport::NodeTarget::Local),
                host: None,
                cli_version: None,
                account: Some(account.clone()),
                magpie: None,
                magpie_urls: vec![],
            };
            assert_eq!(
                selected_data(&target, successful(data.clone())).is_ok(),
                expected
            );
            assert_eq!(
                exact_codex_reading(&account, &data)
                    .ok()
                    .flatten()
                    .is_some(),
                expected
            );
            let mut h = Harness::with(Setup::new().size(640, 350), View { account, data });
            h.frame();
            assert_eq!(h.find(Role::Label, "重置卡：1 次可用").is_some(), expected);
        };
        check(account.clone(), original.clone(), true);
        for invalid in [
            None,
            Some(String::new()),
            Some(" ".into()),
            Some("another-owner".into()),
        ] {
            let mut data = original.clone();
            data.codex[0].quota_identity = invalid;
            check(account.clone(), data, false);
        }
        let mut missing = account.clone();
        missing.quota_identity = None;
        check(missing, original.clone(), false);
        let mut pending = account.clone();
        pending.reauth_pending = Some(true);
        check(pending, original.clone(), false);
        let mut data = original.clone();
        data.codex[0].codex_home = "other-home".into();
        check(account.clone(), data, false);
        let mut duplicate = original;
        duplicate.codex.push(row);
        check(account, duplicate, false);
    }
}
