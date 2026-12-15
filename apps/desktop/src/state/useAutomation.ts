import { useEffect } from "react";
import { RATE_LIMITED } from "../lib/quotaProblems";
import { ipcCall } from "../lib/ipc";
import type { DesktopPreferences, ManagedNode, NodeCallOutcome } from "../lib/types";
import { requestsFor } from "../workbench/accountRows";
import { isPending, needsUpdate, readFor, type QuotaRead } from "./quotaRequests";
import { nodeKey } from "./snapshotMerge";
import { snapshotStore } from "./snapshotStore";
import { getNodeLock, withNodeLock } from "./useNodeLock";

type SavedLogin = { saved: boolean; alias: string | null };

export function due(read: QuotaRead | undefined, minutes: number, now: number) {
  if (isPending(read)) return false;
  const cooldown = read?.message === RATE_LIMITED ? Math.max(60, minutes) : minutes;
  return read?.finishedAt == null || now - read.finishedAt >= cooldown * 60_000;
}

async function saveNewLogins(node: ManagedNode, cancelled: () => boolean, failed: Set<string>) {
  await withNodeLock(node.id, "检查本机新登录", async () => {
    let changed = false;
    for (const provider of ["codex", "agy"] as const) {
      if (cancelled()) break;
      const name = provider === "agy" ? "AGY" : "Codex";
      try {
        const result = await ipcCall<NodeCallOutcome<SavedLogin>>("account_save_if_new", { expected_node: node, provider });
        if (!result.ok || !result.data) throw Error();
        failed.delete(provider);
        if (!result.data.saved) continue;
        changed = true;
        snapshotStore.setBackgroundNotice({ tone: "ok", text: name + " 新登录已保存为「" + result.data.alias + "」。" });
      } catch {
        if (!failed.has(provider)) snapshotStore.setBackgroundNotice({
          tone: "warn", text: "未能自动保存 " + name + " 登录，请核对本机账号和 acct 版本后手动保存。",
        });
        failed.add(provider);
      }
    }
    if (changed || failed.size) snapshotStore.bumpOperationsVersion();
    if (changed) await snapshotStore.refreshNodeState(node.id);
  });
}

async function poll(minutes: number, cancelled: () => boolean) {
  const start = snapshotStore.getState();
  // 每次只提交一行。手动查额、设备变更或关闭自动查额时，不再排入后续请求。
  for (const node of start.nodes) {
    if (needsUpdate(start, node)) continue;
    const rows = requestsFor(node, start.snapshots[node.id], "all", "");
    for (const request of rows) {
      if (cancelled()) return;
      const state = snapshotStore.getState();
      const current = state.nodes.find(n => n.id === node.id);
      if (getNodeLock(node.id) || !current || nodeKey(current) !== nodeKey(node) || needsUpdate(state, node)) break;
      // 同一设备与服务在收到限流回执后暂停后续自动查询，手动操作仍可用。
      const now = Date.now();
      const limited = rows.some(row => {
        if (row.query.provider !== request.query.provider) return false;
        const read = readFor(state, row);
        return read?.message === RATE_LIMITED && !due(read, minutes, now);
      });
      if (limited || !due(readFor(state, request), minutes, now)) continue;
      await snapshotStore.quota.refresh(request);
    }
  }
}

export function useAutomation(preferences: DesktopPreferences, disabled: boolean) {
  const { auto_quota, quota_interval_mins = 30, auto_save_logins } = preferences;
  useEffect(() => {
    if (disabled || (!auto_quota && !auto_save_logins)) return;
    let cancelled = false, polling = false, saving = false, lastSaveCheck = 0, refreshPending = false;
    const failed = new Set<string>();
    const stopped = () => cancelled;
    async function tick(foreground: boolean) {
      if (cancelled) return;
      if (auto_save_logins && foreground && !saving && Date.now() - lastSaveCheck >= 3000) {
        const state = snapshotStore.getState();
        const node = state.nodes.find(n => n.enabled && n.target.kind === "local");
        if (node && !getNodeLock(node.id) && state.snapshots[node.id]?.connectivity.state === "ready") {
          saving = true;
          lastSaveCheck = Date.now();
          try { await saveNewLogins(node, stopped, failed); }
          finally { saving = false; }
        }
      }
      if (!auto_quota || cancelled) return;
      if (polling || saving) { refreshPending = true; return; }
      polling = true;
      try {
        do {
          refreshPending = false;
          await poll(quota_interval_mins, stopped);
        } while (refreshPending && !cancelled);
      }
      finally { polling = false; }
    }
    const resume = () => { if (!document.hidden) void tick(true); };
    // 各设备的首次状态异步到达。只观察状态读取的时间戳，额度回执本身不会再次触发。
    let timestamps = snapshotStore.getState().updatedAt;
    let startup = window.setTimeout(() => void tick(true), 0);
    const unsubscribe = snapshotStore.subscribe(() => {
      const next = snapshotStore.getState().updatedAt;
      if (timestamps === next) return;
      timestamps = next;
      window.clearTimeout(startup);
      startup = window.setTimeout(() => void tick(lastSaveCheck === 0), 0);
    });
    const timer = auto_quota ? window.setInterval(() => void tick(false), 60_000) : undefined;
    window.addEventListener("focus", resume);
    document.addEventListener("visibilitychange", resume);
    return () => {
      cancelled = true;
      unsubscribe();
      window.clearTimeout(startup);
      window.clearInterval(timer);
      window.removeEventListener("focus", resume);
      document.removeEventListener("visibilitychange", resume);
    };
  }, [disabled, auto_quota, auto_save_logins, quota_interval_mins]);
}
