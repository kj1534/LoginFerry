import { queryQuota } from "../lib/api";
import { isGcpFallback, windowPct } from "../lib/quotaView";
import { quotaAction, quotaFailure, UPDATE_ACCT } from "../lib/quotaProblems";
import { accountEntries } from "../lib/view";
import type { AccountEntry, ManagedNode, NodeCallOutcome, NodeSnapshot, QuotaData, QuotaQuery } from "../lib/types";
import { nodeGateways, reconcileGateways } from "../overview/magpieGroup";
import type { SnapshotState } from "./snapshotMerge";
import { now, targetKey } from "./snapshotMerge";
import { mergeOnline } from "./offlineCache";

export type QuotaRequest = { node: ManagedNode; query: QuotaQuery };
export type ReadState = "queued" | "reading" | "ok" | "cached" | "failed";
export type QuotaRead = { state: ReadState; message: string; identity: string; ticket: number; finishedAt?: number };
export type QuotaBatch = { title: string; requests: QuotaRequest[] };
export const quotaKey = (id: string, query: QuotaQuery) => JSON.stringify([id, query.provider,
  query.provider === "codex" ? query.scope : null, query.provider === "magpie" ? null : query.alias]);

export function quotaQuery(account: AccountEntry): QuotaQuery {
  return account.provider === "agy" ? { provider: "agy", alias: account.alias }
    : { provider: "codex", scope: account.scope ?? "desktop", alias: account.alias };
}

export function sameAccount(account: AccountEntry, query: QuotaQuery) {
  return query.provider !== "magpie" && account.provider === query.provider && account.alias === query.alias
    && (query.provider === "agy" || (account.scope ?? "desktop") === query.scope);
}

// 设备名、账号名可重复。返回的额度只属于同一端点、同一范围、同一凭据。
export function identity(state: SnapshotState, request: QuotaRequest) {
  const { node, query } = request;
  const current = state.snapshots[node.id];
  if (!node.enabled || !current?.node.enabled || current.connectivity.state !== "ready" || current.refreshError) return null;
  const revision = state.configRevision[node.id];
  if (query.provider === "magpie") return JSON.stringify([revision, current.status.data?.providers.magpie]);
  const row = accountEntries(current.accounts.data).find(a => sameAccount(a, query));
  if (!current.accounts.ok || !row || (query.provider === "agy" && isGcpFallback(row))) return null;
  return JSON.stringify([revision, row.email, row.codex_home, row.auth_method, row.project_id, row.location]);
}

export function readFor(state: SnapshotState, request: QuotaRequest) {
  const read = state.quotaReads?.[quotaKey(request.node.id, request.query)];
  return read && read.identity === identity(state, request) ? read : undefined;
}

export function needsUpdate(state: SnapshotState, node: ManagedNode) {
  const snapshot = state.snapshots[node.id];
  if (!snapshot || snapshot.connectivity.state !== "ready" || snapshot.refreshError) return false;
  return (!!snapshot.status.data && !snapshot.status.data.cli_version) ||
    accountEntries(snapshot.accounts.data).some(account =>
      readFor(state, { node, query: quotaQuery(account) })?.message === UPDATE_ACCT);
}

export const isPending = (value?: QuotaRead) => value?.state === "reading" || value?.state === "queued";

function failure(message?: string | null) {
  const code = message?.split(":")[0] ?? "";
  return quotaFailure(message ?? "") ?? quotaAction({ code, message: "", details: null });
}

type MergeResult = { data?: QuotaData; state: "ok" | "cached" | "failed"; message: string };
export function mergeQuery(snapshot: NodeSnapshot, query: QuotaQuery, reply: NodeCallOutcome<QuotaData>): MergeResult {
  const payload = reply.data;
  const old = snapshot.quota.data ?? { codex: [], agy: [], magpie: null };
  const bad = (message: string): MergeResult => ({ state: "failed", message });
  if (!payload || quotaFailure(reply.error ?? "") === UPDATE_ACCT) return bad(failure(reply.error));
  if (query.provider === "magpie") {
    const gateways = nodeGateways(payload);
    if (!gateways.length) return bad(failure(reply.error));
    const issue = gateways.some(g => g.error || g.quotas.some(row => row.error));
    if (issue && gateways.every(g => g.error && !g.quotas.length)) return bad("网关未返回额度");
    const data = { ...old, magpie: payload.magpie, magpie_gateways: gateways };
    return { data, state: issue || !reply.ok ? "failed" : "ok", message: issue || !reply.ok ? "部分网关读取失败" : "已刷新" };
  }

  if (query.provider === "codex") {
    const item = payload.codex.find(r => r.alias === query.alias && r.scope === query.scope);
    const error = item?.error ?? payload.codex_error;
    if (!item || item.error) return bad(error ? quotaAction(error) : failure(reply.error ?? "ACCOUNT_NOT_FOUND"));
    const cached = item.source === "rollout_cache";
    if (error && !cached) return bad(quotaAction(error));
    if (!cached && !reply.ok) return bad(failure(reply.error));
    if (item.ordinary_usage_allowed !== false && !Object.values(item.windows).some(w => windowPct(w) !== null)) {
      return bad("没有可用的额度读数");
    }
    const data = { ...old, codex: [...old.codex.filter(r => r.alias !== query.alias || r.scope !== query.scope), item] };
    delete data.codex_error;
    return { data, state: cached ? "cached" : "ok", message: cached ? "实时查询失败，显示缓存" : "已刷新" };
  }
  const item = payload.agy.find(r => r.alias === query.alias);
  const error = item?.error ?? payload.agy_error;
  if (!item || error || !reply.ok) return bad(error ? quotaAction(error) : failure(reply.error ?? "ACCOUNT_NOT_FOUND"));
  if (!isGcpFallback(item) && !Object.values(item.buckets).some(w => windowPct(w) !== null)) return bad("没有可用的额度读数");
  const data = { ...old, agy: [...old.agy.filter(r => r.alias !== query.alias), item] };
  delete data.agy_error;
  return { data, state: "ok", message: "已刷新" };
}

// 设备状态、体检与额度各有独立的生命周期。查额不推进切换预检的版本，也不改设备状态时间。
export function createQuotaRequests(
  get: () => SnapshotState, commit: (next: SnapshotState) => void, query = queryQuota,
) {
  const pending = new Map<string, Promise<void>>();
  // 同一台设备的 AGY usage 共用凭据锁。其他设备和 Codex 查询仍可占用剩余并发。
  const agyBusy = new Set<string>();
  const queue: { device: string | null; start: () => void }[] = [];
  let running = 0, sequence = 0;
  function pump() {
    while (running < 3 && queue.length) {
      const available = queue.findIndex(job => !job.device || !agyBusy.has(job.device));
      if (available < 0) return;
      const job = queue.splice(available, 1)[0]!;
      running++;
      if (job.device) agyBusy.add(job.device);
      job.start();
    }
  }
  function refresh(request: QuotaRequest): Promise<void> {
    const { node, query: target } = request;
    const id = node.id;
    const key = quotaKey(id, target);
    const initial = identity(get(), request);
    if (!initial) return Promise.resolve();
    const prior = pending.get(key);
    if (prior && isPending(readFor(get(), request))) return prior;
    const ticket = ++sequence;
    const update = (state: ReadState, message: string, data?: QuotaData) => {
      const base = get();
      if (state !== "queued" && (base.quotaReads?.[key]?.ticket !== ticket || identity(base, request) !== initial)) return;
      const next = { ...base, quotaReads: { ...base.quotaReads, [key]: { state, message, identity: initial, ticket,
        ...(state === "reading" || state === "queued" ? {} : { finishedAt: Date.now() }) } } };
      if (data) {
        const current = base.snapshots[id]!;
        const reading: NodeSnapshot = { ...current, retainedQuotaAt: now(),
          quota: { ok: true, data, error: null, exit_code: 0 } };
        next.snapshots = { ...next.snapshots, [id]: reading };
        next.lastOnlineSnapshots = { ...base.lastOnlineSnapshots, [id]: mergeOnline(base.lastOnlineSnapshots[id], reading, now()) };
        if (target.provider === "magpie") next.fleetMagpieGateways = reconcileGateways(base.fleetMagpieGateways, reading);
      }
      commit(next);
    };
    update("queued", "等待查询");
    const run = async () => {
      if (identity(get(), request) !== initial || get().quotaReads?.[key]?.ticket !== ticket) return;
      update("reading", "正在查询");
      try {
        const result = await query(node, target);
        const current = get().snapshots[id];
        if (!current) return;
        const merged = mergeQuery(current, target, result);
        update(merged.state, merged.message, merged.data);
      } catch (error) {
        update("failed", failure(String(error)));
      }
    };
    const device = target.provider === "agy" ? targetKey(node.target) : null;
    const work = new Promise<void>(resolve => {
      queue.push({ device, start: () => void run().finally(() => {
        if (pending.get(key) === work) pending.delete(key);
        const latest = get();
        if (latest.quotaReads?.[key]?.ticket === ticket && identity(latest, request) !== initial) {
          const quotaReads = { ...latest.quotaReads };
          delete quotaReads[key];
          commit({ ...latest, quotaReads });
        }
        if (device) agyBusy.delete(device);
        running--;
        resolve();
        pump();
      }) });
    });
    pending.set(key, work);
    pump();
    return work;
  }
  function batch(requests: readonly QuotaRequest[], title: string) {
    const selected = new Map(requests.filter(r => identity(get(), r))
      .map(r => [quotaKey(r.node.id, r.query), r]));
    commit({ ...get(), quotaBatch: { title, requests: [...selected.values()] } });
    return Promise.all([...selected.values()].map(refresh));
  }
  return { refresh, batch, clear: () => commit({ ...get(), quotaBatch: null }) };
}
