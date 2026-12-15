// 设备快照的单一数据源（配合 `useSyncExternalStore`）。
//
// 写入快照、更新设备配置、删除设备都会让该设备 `epoch` 加 1；每次刷新占用一个全局递增 `seq`，
// 设备级 `nodeSeq` 保证慢的全量刷新压不掉更新的单设备刷新、编辑或已删除的设备。

import { useSyncExternalStore } from "react";

import { createQuotaRequests, quotaKey } from "./quotaRequests";
import { renameSnapshot } from "./renameAccount";
import { queryDoctor, fleetRefresh, listNodes, refreshNode, refreshNodeState } from "../lib/api";
import type { AccountRenameRequest, ManagedNode, NodeSnapshot, UpsertNodeResult } from "../lib/types";
import type { BackgroundNotice, ChangedSlot, SnapshotFetchers, SnapshotState, RefreshResult } from "./snapshotMerge";
import { connectionKey, errorText, fleetGatewaysOf, now, recordNodeState, recordSnapshot, trackIssueEpochs } from "./snapshotMerge";
import { reconcileRoster, serialQueue } from "./roster";
import { reconcileLogins } from "./pendingLogin";

const INITIAL: SnapshotState = {
  configRevision: {}, nodeErrors: {}, fleetError: null, updatedAt: {},
  nodes: [], snapshots: {}, lastOnlineSnapshots: {}, fleetMagpieGateways: [], epochs: {}, issueEpochs: {},
  activeIssueKeys: [], loading: true, refreshing: false, lastUpdatedAt: null,
  operationsVersion: 0, backgroundNotice: null };

export function createSnapshotStore(fetchers: SnapshotFetchers, onRoster?: (nodes: ManagedNode[]) => void) {
  let state = INITIAL;
  const listeners = new Set<() => void>();
  const nodeSeq = new Map<string, number>();
  const notices: BackgroundNotice[] = [];
  const enqueue = serialQueue();
  const quota = createQuotaRequests(() => state, commit);
  let latestAllTicket = 0, seq = 0, active = 0, noticeSeq = 0;

  function commit(next: SnapshotState) {
    const changed = next.snapshots !== state.snapshots || next.nodes !== state.nodes;
    const rosterChanged = next.nodes !== state.nodes;
    state = changed ? trackIssueEpochs(next, next.snapshots, next.nodes) : next;
    if (rosterChanged) onRoster?.(state.nodes);
    for (const listener of listeners) listener();
  }

  function begin() {
    const ticket = ++seq;
    active++;
    commit({ ...state, refreshing: true });
    return ticket;
  }

  function settle(next: SnapshotState) {
    active--;
    commit({ ...next, loading: false, refreshing: active > 0 });
  }

  function failed(base: SnapshotState, id: string, message: string) {
    const previous = base.snapshots[id];
    return { ...base, nodeErrors: { ...base.nodeErrors, [id]: message },
      epochs: { ...base.epochs, [id]: (base.epochs[id] ?? 0) + 1 },
      snapshots: previous ? { ...base.snapshots, [id]: { ...previous, refreshError: message } } : base.snapshots };
  }

  async function refreshAll() {
    const start = state.configRevision;
    const priorSnapshots = state.snapshots;
    const ticket = begin();
    latestAllTicket = ticket;
    const [roster, fleet] = await Promise.allSettled([fetchers.fetchNodes(), fetchers.fetchAll()]);
    if (ticket !== latestAllTicket) return settle(state);
    const error = roster.status === "rejected" ? errorText(roster.reason) || "没能读取设备列表"
      : fleet.status === "rejected" ? errorText(fleet.reason) || "没能刷新设备" : null;
    let next = roster.status === "fulfilled" ? reconcileRoster(state, roster.value, start) : state;
    const observed = new Map(fleet.status === "fulfilled" ? fleet.value.nodes.map(s => [s.node.id, s]) : []);
    const skipped = new Set<string>();
    let complete = error === null;
    for (const node of next.nodes) {
      const id = node.id;
      const reading = observed.get(id);
      if (start[id] !== state.configRevision[id] || (nodeSeq.get(id) ?? 0) > ticket) {
        skipped.add(id);
        if (node.enabled) complete = false;
        continue;
      }
      if (!reading || connectionKey(reading.node) !== connectionKey(node)) {
        skipped.add(id);
        if (node.enabled) {
          complete = false;
          if (!next.snapshots[id] || priorSnapshots[id] === next.snapshots[id] || reading) {
            next = failed(next, id, error ?? "没有收到与当前设备配置匹配的读数");
          }
        }
        continue;
      }
      // Only a matching observation supersedes an in-flight single-device read.
      nodeSeq.set(id, ticket);
      next = recordSnapshot(next, reading);
    }
    if (fleet.status === "fulfilled") {
      next = { ...next, fleetMagpieGateways: fleetGatewaysOf(fleet.value.magpie_gateways ?? [],
        next.snapshots, next.nodes, id => skipped.has(id)) };
    }
    settle({ ...next, fleetError: error, lastUpdatedAt: complete ? now() : state.lastUpdatedAt });
  }

  // 只读取名单和状态，不依赖查额。并发上限避免同时启动大量 SSH / WSL 进程。
  async function refreshAllState() {
    const revisions = state.configRevision;
    const ticket = begin();
    latestAllTicket = ticket;
    try {
      const nodes = await fetchers.fetchNodes();
      if (ticket !== latestAllTicket) return;
      const next = reconcileRoster(state, nodes, revisions);
      commit({ ...next, loading: false, fleetError: null });
      const pending = next.nodes.filter(node => node.enabled).sort((a, b) =>
        Number(b.target.kind === "local") - Number(a.target.kind === "local"));
      const worker = async () => {
        while (ticket === latestAllTicket && pending.length) {
          const node = pending.shift()!;
          if (next.configRevision[node.id] !== state.configRevision[node.id] || (nodeSeq.get(node.id) ?? 0) > ticket) continue;
          await refreshOne(node.id, true);
        }
      };
      await Promise.all(Array.from({ length: Math.min(3, pending.length) }, worker));
    } catch (error) {
      if (ticket === latestAllTicket) commit({ ...state, fleetError: errorText(error) || "未能读取设备列表" });
    } finally {
      settle(state);
    }
  }

  async function refreshOne(id: string, stateOnly = false, changed?: ChangedSlot): Promise<RefreshResult> {
    const revision = state.configRevision[id];
    const ticket = begin();
    nodeSeq.set(id, ticket);
    commit({ ...state, readingNodes: { ...state.readingNodes, [id]: ticket } });
    const stale = () => nodeSeq.get(id) !== ticket || revision !== state.configRevision[id] || revision === undefined;
    let next: SnapshotState | undefined;
    try {
      const fetch = stateOnly ? fetchers.fetchNodeState : fetchers.fetchNode;
      if (!fetch) throw Error("当前版本未提供独立状态刷新");
      const snapshot = await fetch(id);
      if (stale()) return { kind: "superseded" };
      const current = state.nodes.find(node => node.id === id);
      if (!current || snapshot.node.id !== id || connectionKey(current) !== connectionKey(snapshot.node)) {
        throw new Error("设备连接已变更，请刷新全部设备后再试");
      }
      next = stateOnly ? recordNodeState(state, snapshot, changed) : recordSnapshot(state, snapshot);
      return { kind: "updated", snapshot: next.snapshots[id]! };
    } catch (reason) {
      if (stale()) return { kind: "superseded" };
      const error = errorText(reason) || "读取设备失败";
      next = failed(state, id, error);
      return { kind: "failed", error };
    } finally {
      const settled = next ?? state;
      const readingNodes = { ...settled.readingNodes };
      if (readingNodes[id] === ticket) delete readingNodes[id];
      const quotaReads = { ...settled.quotaReads };
      if (changed && !stale()) {
        const query = changed.provider === "agy" ? { provider: "agy" as const, alias: changed.alias }
          : { provider: "codex" as const, scope: changed.scope ?? "desktop", alias: changed.alias };
        delete quotaReads[quotaKey(id, query)];
      }
      settle({ ...settled, readingNodes, quotaReads });
    }
  }

  function renameAccount(request: AccountRenameRequest, node: ManagedNode) {
    const id = request.node_id;
    const current = state.snapshots[id];
    if (!current || connectionKey(current.node) !== connectionKey(node)) return;
    nodeSeq.set(id, ++seq);
    const cached = state.lastOnlineSnapshots[id];
    const quotaReads = { ...state.quotaReads };
    for (const alias of [request.old_alias, request.new_alias]) {
      delete quotaReads[quotaKey(id, request.provider === "agy" ? { provider: "agy", alias }
        : { provider: "codex", scope: request.scope ?? "desktop", alias })];
    }
    commit({ ...state, quotaReads,
      epochs: { ...state.epochs, [id]: (state.epochs[id] ?? 0) + 1 },
      snapshots: { ...state.snapshots, [id]: renameSnapshot(current, request) },
      lastOnlineSnapshots: cached ? { ...state.lastOnlineSnapshots,
        [id]: { ...cached, snapshot: renameSnapshot(cached.snapshot, request) } } : state.lastOnlineSnapshots,
    });
  }

  async function runDoctor(node: ManagedNode) {
    const id = node.id;
    if (state.runningDoctors?.[id]) return;
    const revision = state.configRevision[id];
    commit({ ...state, runningDoctors: { ...state.runningDoctors, [id]: true } });
    const doctor = await queryDoctor(node).catch(() => ({
      ok: false, error: "体检未完成，请确认设备在线后重试。", data: null, exit_code: null,
    }));
    const current = state.snapshots[id];
    commit({ ...state, runningDoctors: { ...state.runningDoctors, [id]: false },
      snapshots: current && revision === state.configRevision[id] && current.connectivity.state === "ready"
        ? { ...state.snapshots, [id]: { ...current, doctor } } : state.snapshots });
  }

  function applyNodes(nodes: ManagedNode[], snapshot: NodeSnapshot | null = null, start = state.configRevision) {
    let next = reconcileRoster(state, nodes, start);
    if (snapshot) {
      const id = snapshot.node.id;
      const current = next.nodes.find(node => node.id === id);
      if (start[id] === state.configRevision[id] && current && connectionKey(current) === connectionKey(snapshot.node)) {
        nodeSeq.set(id, ++seq);
        next = recordSnapshot(next, snapshot);
      }
    }
    commit(next);
  }

  function applyUpsert({ nodes, snapshot }: UpsertNodeResult): void {
    applyNodes(nodes, snapshot);
  }

  // 写操作也会返回整份名单。等待 IPC 时，新的读取可能已经改动了其中的其他设备。
  function mutateRoster<T>(task: (apply: (change: UpsertNodeResult) => void) => Promise<T>) {
    return enqueue(() => {
      const start = state.configRevision;
      return task(({ nodes, snapshot }) => applyNodes(nodes, snapshot, start));
    });
  }

  return {
    getState: () => state,
    subscribe: (listener: () => void) => {
      listeners.add(listener);
      return () => { listeners.delete(listener); };
    },
    mutateRoster, applyNodes, renameAccount, quota, runDoctor,
    applyUpsert,
    refreshAll, refreshAllState,
    refreshNode: (id: string) => refreshOne(id),
    refreshNodeState: (id: string, changed?: ChangedSlot) => refreshOne(id, true, changed),
    getNodeEpoch: (nodeId: string) => state.epochs[nodeId] ?? 0,
    bumpOperationsVersion: () => commit({ ...state, operationsVersion: state.operationsVersion + 1 }),
    setBackgroundNotice: (notice: Omit<BackgroundNotice, "id">) => {
      notices.push({ ...notice, id: ++noticeSeq });
      commit({ ...state, backgroundNotice: notices[0] });
    },
    clearBackgroundNotice: () => { notices.shift(); commit({ ...state, backgroundNotice: notices[0] ?? null }); },
  };
}

/** 共享单例的接口：`refreshAll` / `refreshNode` 等写入口的完整签名。 */
export type SnapshotStore = ReturnType<typeof createSnapshotStore>;

/** 应用内共享的单例：真实 IPC 走 `lib/api`。 */
const desktopFetchers = {
  fetchNodes: listNodes,
  fetchAll: fleetRefresh,
  fetchNode: refreshNode,
  fetchNodeState: refreshNodeState,
};
export const snapshotStore = createSnapshotStore(desktopFetchers, reconcileLogins);

export function useSnapshotStore(): SnapshotState {
  return useSyncExternalStore(snapshotStore.subscribe, snapshotStore.getState, snapshotStore.getState);
}
