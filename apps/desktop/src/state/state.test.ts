import { reconcileLogins } from "./pendingLogin";
import { connectionKey } from "./snapshotMerge";
import { describe, expect, it } from "vitest";

import { collectIssueKeys, collectIssueOccurrences, deriveOpsBarExpanded, healthKey, pendingKey,
  pruneAckedKeys, recoveryBannerKeys, recoveryKey } from "./issueKeys";
import { addedAliases, clearPendingLogin, dismissPendingLogin, getPendingLogin, hasPendingLogin, listPendingLogins, setPendingLogin } from "./pendingLogin";
import { acquireNodeLock, getNodeLock, NodeBusyError, releaseNodeLock, withNodeLock } from "./useNodeLock";
import { readPersistedTab } from "./usePersistedTab";
import { createSeqGuard } from "./useRequestSeq";
import type { AccountEntry, AccountsData, DoctorCheckKind, DoctorData, ManagedNode, NodeCallOutcome,
  NodeSnapshot, PendingTransaction, QuotaData, StatusData } from "../lib/types";

function memory(): Storage {
  const map = new Map<string, string>();
  return { get length() { return map.size; }, clear: () => map.clear(), key: () => null,
    getItem: (key) => map.get(key) ?? null, removeItem: (key) => void map.delete(key), setItem: (key, value) => void map.set(key, value) };
}

const local = (id: string, extra: Partial<ManagedNode> = {}): ManagedNode =>
  ({ id, name: id, target: { kind: "local" }, enabled: true, ...extra });

function snapshot(node: ManagedNode,
  options: { reachable?: boolean; pending?: PendingTransaction[]; recovery?: boolean;
    failed?: DoctorCheckKind[] } = {}): NodeSnapshot {
  const reachable = options.reachable ?? true;
  const pending = options.pending ?? [];
  const call = <T,>(data: T): NodeCallOutcome<T> => reachable
    ? { ok: true, data, error: null, exit_code: 0 }
    : { ok: false, data: null, error: "unreachable", exit_code: null };
  return {
    node, reachable, connectivity: { state: reachable ? "ready" : "unreachable", summary: null, technical_details: null }, host: reachable ? { hostname: node.id, os: "linux", arch: "x86_64" } : null,
    status: call<StatusData>({ providers: { codex: { active: null, headless_slots: [] }, agy: { active: null },
      magpie: { configured: null, gateway: null, error: null } },
      recovery_required: options.recovery ?? pending.length > 0,
      pending_transactions: pending, services: [], processes: [] }),
    quota: call<QuotaData>({ codex: [], agy: [], magpie: null }),
    accounts: call<AccountsData>({ accounts: [] }),
    doctor: call<DoctorData>({ checks: (options.failed ?? []).map((check) =>
      ({ check, status: "fail" as const, message: "", details: null })) }),
  };
}

describe("request guards", () => {
  it("rejects tickets with a stale seq, a different kind or a changed epoch", () => {
    const guard = createSeqGuard();
    const ticket = guard.next("quota", "a", 3);
    expect(guard.isCurrent(ticket, 3)).toBe(true);
    expect(guard.isCurrent({ ...ticket, nodeId: "b" }, 3)).toBe(false);
    expect(guard.isCurrent(ticket, 4)).toBe(false);
    expect(guard.isCurrent({ ...ticket, kind: "switch" }, 3)).toBe(false);
    const newer = guard.next("quota", "a", 3);
    expect(guard.isCurrent(ticket, 3)).toBe(false);
    expect(guard.isCurrent(newer, 3)).toBe(true);
    expect(guard.currentSeq()).toBe(newer.seq);
  });
  it("persists the selected tab and falls back for unknown values", () => {
    Object.assign(globalThis, { localStorage: memory() });
    globalThis.localStorage.setItem("tab", "magpie");
    expect(readPersistedTab("tab", ["codex", "magpie"], "codex")).toBe("magpie");
    globalThis.localStorage.setItem("tab", "unknown");
    expect(readPersistedTab("tab", ["codex", "magpie"], "codex")).toBe("codex");
  });
});

describe("nodeLock", () => {
  it("excludes concurrent writers and releases the lock even when the task throws", async () => {
    expect(acquireNodeLock("a", "执行账号切换")).toBe(true);
    expect(acquireNodeLock("a", "预热账号")).toBe(false);
    expect(acquireNodeLock("b", "预热账号")).toBe(true);
    expect(getNodeLock("a")).toEqual({ reason: "执行账号切换" });
    await expect(withNodeLock("a", "预热账号", async () => 1)).rejects.toBeInstanceOf(NodeBusyError);
    releaseNodeLock("a");
    releaseNodeLock("b");
    await expect(withNodeLock("a", "执行账号切换", async () => {
      throw new Error("acct failed");
    })).rejects.toThrow("acct failed");
    expect(getNodeLock("a")).toBeNull();
    await expect(withNodeLock("a", "预热账号", async () => "ok")).resolves.toBe("ok");
    expect(getNodeLock("a")).toBeNull();
  });

  it("releases the lock when the task throws synchronously", async () => {
    await expect(withNodeLock("sync", "执行账号切换", () => {
      throw new Error("同步抛出");
    })).rejects.toThrow("同步抛出");
    expect(getNodeLock("sync")).toBeNull();
    // 释放之后同一台设备仍可继续抢锁。
    await expect(withNodeLock("sync", "预热账号", async () => "ok")).resolves.toBe("ok");
  });
});

describe("pendingLogin", () => {
  it("keeps attempts scoped by provider, slot and alias and checks only the requested alias", () => {
    Object.assign(globalThis, { sessionStorage: memory() });
    const first = { nodeId: "a", provider: "codex", scope: "headless", alias: "New-One",
      command: "acct accounts login codex New-One --scope headless",
      openedAt: "2026-12-10T06:00:00Z", baselineAliases: ["primary", "work"] } as const;
    setPendingLogin({ ...first, baselineAliases: [...first.baselineAliases] });
    const pending = getPendingLogin("a")!;
    const account = (alias: string, scope: AccountEntry["scope"] = "headless"): AccountEntry =>
      ({ alias, scope, provider: "codex", codex_home: null, email: null, active: false });
    expect(addedAliases(pending, [account("primary"), account("new-one", "desktop"), account("other")])).toEqual([]);
    expect(addedAliases(pending, [account("new-one")])).toEqual(["new-one"]);
    expect(addedAliases({ ...pending, caseInsensitive: false }, [account("new-one")])).toEqual([]);
    setPendingLogin({ ...pending, scope: "desktop" });
    setPendingLogin({ ...pending, alias: "other" });
    expect(listPendingLogins("a")).toHaveLength(3);
    expect(globalThis.sessionStorage.getItem("acct.pendingLogin.v1")).toContain("a:codex:headless:New-One");
    dismissPendingLogin(pending);
    expect(listPendingLogins("a")).toHaveLength(2);
    clearPendingLogin("a");
    expect(hasPendingLogin("a")).toBe(false);
    expect(globalThis.sessionStorage.getItem("acct.pendingLogin.v1")).toBe("{}");
  });
});

describe("issueKeys", () => {
  const nodes = [local("on"), local("off"), local("quiet")];
  const snapshots: Record<string, NodeSnapshot> = {
    on: snapshot(nodes[0]!, { failed: ["pending_transactions", "codex_binary"],
      pending: [{ provider: "codex", id: "t1", stage: "apply" },
        { provider: "agy", id: "t2", stage: "write" }] }),
    off: snapshot(nodes[1]!, { reachable: false, failed: ["agy_binary"] }),
    quiet: snapshot(nodes[2]!),
  };

  it("collects keys deterministically and only auto-expands for new unacked ones", () => {
    const keys = collectIssueKeys(snapshots, nodes);
    expect(keys).toEqual([recoveryKey("on", "codex"), recoveryKey("on", "agy"),
      pendingKey("on", "t1"), pendingKey("on", "t2"),
      healthKey("on", "pending_transactions"), healthKey("on", "codex_binary")]);
    expect(collectIssueKeys({}, nodes)).toEqual([]);
    expect(deriveOpsBarExpanded(keys, new Set(), new Set(), null)).toBe(true);
    expect(deriveOpsBarExpanded([], new Set(), new Set(), null)).toBe(false);
    // 顶部横幅已经承载的键不再自动弹开。
    expect(deriveOpsBarExpanded([keys[0]!], new Set(), new Set([keys[0]!]), null)).toBe(false);
    const acked = new Set(keys);
    expect(deriveOpsBarExpanded(keys, acked, new Set(), false)).toBe(false);
    expect(deriveOpsBarExpanded(keys, new Set([keys[0]!]), new Set(), null)).toBe(true);
    expect(deriveOpsBarExpanded([...keys, pendingKey("on", "t3")], acked, new Set(), null)).toBe(true);
    expect(deriveOpsBarExpanded(keys, new Set(), new Set(), true)).toBe(true);
    expect(deriveOpsBarExpanded(keys, new Set(), new Set([keys[2]!]), false)).toBe(false);
  });

  it("keeps a recovery flag that has no pending transaction left", () => {
    const flagged = { a: snapshot(local("a"), { recovery: true }) };
    expect(collectIssueKeys(flagged, [local("a")])).toEqual([recoveryKey("a", "pending")]);
    expect([...recoveryBannerKeys("a", flagged)]).toEqual([recoveryKey("a", "pending")]);
    // 有事务时仍按 Provider 出键，不再额外冒一个 pending 键。
    const transactional = { a: snapshot(local("a"),
      { pending: [{ provider: "codex", id: "t1", stage: "apply" }] }) };
    expect(collectIssueKeys(transactional, [local("a")]))
      .toEqual([recoveryKey("a", "codex"), pendingKey("a", "t1")]);
    expect([...recoveryBannerKeys("a", transactional)])
      .toEqual([recoveryKey("a", "codex"), pendingKey("a", "t1")]);
  });

  it("suffixes every key with how often that issue has appeared", () => {
    const keys = collectIssueKeys(snapshots, nodes);
    // 还没记录过次数的键从第 1 次开始。
    expect(collectIssueOccurrences(snapshots, nodes, {})).toEqual(keys.map((key) => `${key}#1`));
    // 复发过的键用当前次数。
    const epochs = { [keys[0]!]: 2, [keys[3]!]: 7 };
    expect(collectIssueOccurrences(snapshots, nodes, epochs)).toEqual([
      `${keys[0]!}#2`,
      `${keys[1]!}#1`,
      `${keys[2]!}#1`,
      `${keys[3]!}#7`,
      `${keys[4]!}#1`,
      `${keys[5]!}#1`,
    ]);
    expect(collectIssueOccurrences({}, nodes, epochs)).toEqual([]);
  });

  it("prunes acknowledgements whose issue has gone away", () => {
    const keys = collectIssueKeys(snapshots, nodes);
    const acked = new Set([...keys, "recovery:gone:codex"]);
    expect([...pruneAckedKeys(acked, keys)]).toEqual(keys);
    expect(pruneAckedKeys(new Set(), keys).size).toBe(0);
    // 异常消失后确认也消失：下一次复现仍会重新提醒。
    expect(pruneAckedKeys(new Set(keys), []).size).toBe(0);
    expect(deriveOpsBarExpanded([keys[0]!], pruneAckedKeys(new Set(keys), []), new Set(), null)).toBe(true);
    expect(deriveOpsBarExpanded([keys[0]!], pruneAckedKeys(new Set(keys), keys), new Set(), null)).toBe(false);
  });
});

it("keeps a pending attempt across rename but drops it on retarget or removal", () => {
  const node = { id: "login-node", target: { kind: "ssh" as const, host: "demo" }, name: "Device", enabled: true };
  const pending = { nodeId: node.id, provider: "agy" as const, alias: "work", scope: null,
    command: null, baselineAliases: [], connection: connectionKey(node), openedAt: new Date().toISOString() };
  setPendingLogin(pending);
  reconcileLogins([{ ...node, name: "Renamed" }]);
  expect(hasPendingLogin(node.id)).toBe(true);
  reconcileLogins([{ ...node, target: { kind: "ssh", host: "other" } }]);
  expect(hasPendingLogin(node.id)).toBe(false);
  setPendingLogin(pending);
  reconcileLogins([]);
  expect(hasPendingLogin(node.id)).toBe(false);
});
