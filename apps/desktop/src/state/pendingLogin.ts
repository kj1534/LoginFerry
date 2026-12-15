// 引导登录的待确认状态：应用级、跨视图、非模态，并同步到 sessionStorage，
// 因此刷新页面后横条仍在，关掉标签页就自然清空。

import { useCallback, useSyncExternalStore } from "react";

import { connectionKey } from "./snapshotMerge";
import type { ManagedNode, AccountEntry, AccountProvider, AccountScope } from "../lib/types";

import { storage, readStorage, pendingLoginKey, PENDING_LOGIN_STORAGE_KEY } from "./loginStorage";
export { pendingLoginKey, PENDING_LOGIN_STORAGE_KEY };

export interface PendingLogin {
  nodeId: string;
  provider: AccountProvider;
  scope: AccountScope | null;
  alias: string | null;
  command: string | null;
  /** 打开终端的时间（ISO），横条据此显示「已在 HH:mm 打开终端登录」。 */
  openedAt: string;
  /** 打开终端时该设备的账号别名快照，用于判断「有没有新增」。 */
  baselineAliases: string[];
  connection?: string;
  trusted?: boolean;
  caseInsensitive?: boolean;
}

type PendingMap = Record<string, PendingLogin>;

const listeners = new Set<() => void>();

let state: PendingMap = readStorage();

function persist(): void {
  const store = storage();
  if (store === null) {
    return;
  }
  try {
    store.setItem(PENDING_LOGIN_STORAGE_KEY, JSON.stringify(state));
  } catch {
    // 隐私模式或配额满：内存状态仍然可用，不阻塞交互。
  }
}

function commit(next: PendingMap): void {
  state = next;
  persist();
  for (const listener of listeners) {
    listener();
  }
}

function newest(entries: readonly PendingLogin[]): PendingLogin | null {
  return entries.reduce<PendingLogin | null>(
    (latest, entry) =>
      latest === null || entry.openedAt > latest.openedAt ? entry : latest,
    null,
  );
}

export function setPendingLogin(pending: PendingLogin): void {
  commit({ ...state, [pendingLoginKey(pending)]: pending });
}

export function dismissPendingLogin(pending: PendingLogin): void {
  const key = pendingLoginKey(pending);
  if (state[key] !== pending) return;
  const next = { ...state };
  delete next[key];
  commit(next);
}

export function clearPendingLogin(nodeId: string, provider?: AccountProvider): void {
  const next: PendingMap = {};
  let removed = false;
  for (const [key, entry] of Object.entries(state)) {
    if (entry.nodeId === nodeId && (provider === undefined || entry.provider === provider)) {
      removed = true;
      continue;
    }
    next[key] = entry;
  }
  if (removed) {
    commit(next);
  }
}

export function reconcileLogins(nodes: ManagedNode[]) {
  const keys = new Map(nodes.map(node => [node.id, connectionKey(node)]));
  for (const entry of Object.values(state)) {
    if (!entry.connection || keys.get(entry.nodeId) !== entry.connection) dismissPendingLogin(entry);
  }
}

export function getPendingLogin(nodeId: string): PendingLogin | null {
  return newest(
    Object.values(state).filter((entry) => entry.nodeId === nodeId),
  );
}

export function listPendingLogins(nodeId: string): PendingLogin[] {
  return Object.values(state).filter((entry) => entry.nodeId === nodeId).sort((left, right) => left.openedAt.localeCompare(right.openedAt));
}

export function hasPendingLogin(nodeId: string): boolean {
  return Object.values(state).some((entry) => entry.nodeId === nodeId);
}

export function subscribePendingLogin(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function loginAlias(pending: PendingLogin, alias: string) {
  return pending.scope === "headless" && pending.caseInsensitive !== false
    ? alias.replace(/[A-Z]/g, letter => letter.toLowerCase()) : alias;
}

/** 只有可信的「原先没有这个别名」才可自动确认，避免把已有槽当成本次登录。 */
export function canWatchLogin(pending: PendingLogin): boolean {
  const { alias, connection, trusted, baselineAliases } = pending;
  return !!(alias && connection && trusted)
    && !baselineAliases.some(item => loginAlias(pending, item) === loginAlias(pending, alias!));
}

/** 相对打开终端那一刻新增的别名；空数组表示还没看到新账号。 */
export function addedAliases(pending: PendingLogin, accounts: readonly AccountEntry[]): string[] {
  const normalize = (alias: string) => loginAlias(pending, alias);
  const baseline = new Set(pending.baselineAliases.map(normalize));
  const target = pending.alias === null ? null : normalize(pending.alias);
  return accounts
    .filter(({ provider, scope, alias }) => provider === pending.provider && scope === pending.scope
      && !baseline.has(normalize(alias)) && (target === null || normalize(alias) === target))
    .map(({ alias }) => alias);
}

/** 当前设备的待确认登录；不传设备 id 时取全局最新一条。 */
export function usePendingLogin(nodeId?: string): PendingLogin | null {
  const read = useCallback(
    () => (nodeId === undefined ? newest(Object.values(state)) : getPendingLogin(nodeId)),
    [nodeId],
  );
  return useSyncExternalStore(subscribePendingLogin, read, () => null);
}

const empty: PendingMap = {};
const readSnapshot = () => state;
const readServerSnapshot = () => empty;

export function usePendingLogins(nodeId: string): PendingLogin[] {
  useSyncExternalStore(subscribePendingLogin, readSnapshot, readServerSnapshot);
  return listPendingLogins(nodeId);
}
