import { describe, expect, it } from "vitest";
import { demoInvoke } from "../lib/demo";
import { quotaAction, UPDATE_ACCT } from "../lib/quotaProblems";
import { isGcpFallback } from "../lib/quotaView";
import type { ManagedNode, NodeCallOutcome, NodeSnapshot, QuotaData, QuotaQuery } from "../lib/types";
import { requestsFor } from "../workbench/accountRows";
import { createQuotaRequests, mergeQuery, needsUpdate, readFor, type QuotaRequest } from "./quotaRequests";
import { createSnapshotStore } from "./snapshotStore";

const current = (node_id = "local") => demoInvoke<NodeSnapshot>("refresh_node_state", { node_id });
const targeted = (expected_node: ManagedNode, query: QuotaQuery) =>
  demoInvoke<NodeCallOutcome<QuotaData>>("query_quota", { expected_node, query });
const isolated: QuotaQuery = { provider: "codex", alias: "primary", scope: "headless" };
const desktop: QuotaQuery = { ...isolated, scope: "desktop" };

async function testState() {
  const local = await current();
  const other = await current("wsl:Ubuntu");
  const store = createSnapshotStore({
    fetchNode: current,
    fetchNodes: async () => [local.node, other.node],
    fetchAll: async () => { throw Error("unexpected full refresh"); },
    fetchNodeState: current,
  });
  await store.refreshAllState();
  return store.getState();
}

describe("targeted quota requests", () => {
  it.each([
    ["CREDENTIAL_INVALID", "需重新登录"],
    ["QUOTA_FORBIDDEN", "无权读取额度"],
    ["QUOTA_RATE_LIMITED", "请求过于频繁"],
    ["QUOTA_TIMEOUT", "查询超时"],
    ["QUOTA_NETWORK", "网络连接失败"],
    ["QUOTA_RESPONSE", "服务未返回可用额度"],
    ["PREFLIGHT_BLOCKED", "请先检查"],
    ["COMMAND_FAILED", "请检查 AGY"],
  ])("maps %s to a safe action", (code, action) => {
    const result = quotaAction({ code, message: "https://invalid.example/private", details: null });
    expect(result).toContain(action);
    expect(result).not.toContain("private");
  });

  it.each([[401, "需重新登录"], [403, "无权读取额度"], [429, "请求过于频繁"]] as const)(
    "handles direct HTTP %i without exposing the raw message", (http_status, message) => {
      expect(quotaAction({ code: "DIRECT_QUOTA", message: "", details: { http_status } })).toContain(message);
    });

  it.each([
    [isolated, "Select one existing Codex account and its scope"],
    [{ provider: "agy", alias: "spare" }, "The requested AGY account does not exist"],
  ] as const)("asks to refresh the account list when %o disappears, without blocking this device", async (query, reason) => {
    let state = await testState();
    const node = state.nodes[0]!;
    const request = { node, query };
    const manager = createQuotaRequests(() => state, next => { state = next; },
      async () => ({ ok: false, data: null, exit_code: 2, error: "INVALID_ARGS: " + reason }));
    await manager.refresh(request);
    expect(readFor(state, request)).toMatchObject({ state: "failed", message: "请刷新状态，核对账号" });
    expect(needsUpdate(state, node)).toBe(false);
  });

  it("directs a legacy CLI to update, and omits unversioned devices and GCP projects from the batch", async () => {
    const state = await testState();
    const snapshot = state.snapshots.local!;
    const result = mergeQuery(snapshot, isolated, { ok: false, data: null, exit_code: null,
      error: "Invalid target: 此设备上的 acct 不支持直接查额，请更新至 0.2.0 或更高版本" });
    expect(result).toEqual({ state: "failed", message: UPDATE_ACCT });
    expect(requestsFor(snapshot.node, snapshot, "agy", "").map(r => r.query)).toEqual([
      { provider: "agy", alias: "active" }, { provider: "agy", alias: "spare" },
    ]);
    expect(isGcpFallback({ billing_note: "GCP project billing; consumer quota does not apply" })).toBe(true);
    snapshot.status.data!.cli_version = null;
    expect(needsUpdate(state, snapshot.node)).toBe(true);
    expect(requestsFor(snapshot.node, snapshot, "all", "")).toEqual([]);
  });

  it("keeps different scopes separate and does not replace trusted observations on a failed retry", async () => {
    let state = await testState();
    const node = state.nodes[0]!;
    const request = { node, query: isolated };
    let failed = false;
    const manager = createQuotaRequests(() => state, next => { state = next; }, async (n, q) => {
      if (failed) throw new Error("HTTP 429");
      return targeted(n, q);
    });
    await manager.refresh(request);
    const saved = state.snapshots.local!.quota;
    expect(saved.data?.codex.map(item => item.scope)).toEqual(["headless"]);
    expect(readFor(state, { node, query: desktop })).toBeUndefined();
    failed = true;
    await manager.refresh(request);
    expect(state.snapshots.local!.quota).toEqual(saved);
    expect(readFor(state, request)).toMatchObject({ state: "failed", message: "请求过于频繁，稍后再试" });
    const wrong = mergeQuery(state.snapshots.local!, desktop, await targeted(node, isolated));
    expect(wrong.state).toBe("failed");
  });

  it("serializes AGY by endpoint, allows unrelated work, and shares duplicate requests", async () => {
    let state = await testState();
    const local = state.nodes[0]!, other = state.nodes[1]!;
    const requests: QuotaRequest[] = [
      { node: local, query: { provider: "agy", alias: "active" } },
      { node: local, query: { provider: "agy", alias: "spare" } },
      { node: other, query: { provider: "agy", alias: "active" } },
      { node: local, query: desktop },
    ];
    const started: string[] = [];
    let release!: () => void;
    const gate = new Promise<void>(done => { release = done; });
    const manager = createQuotaRequests(() => state, next => { state = next; }, async (node, query) => {
      const label = node.id + "/" + ("alias" in query ? query.alias : "-");
      started.push(label);
      if (label === "local/active") await gate;
      return targeted(node, query);
    });
    const batch = manager.batch(requests, "全部设备");
    const duplicate = manager.refresh(requests[0]!);
    expect(started).toEqual(["local/active", "wsl:Ubuntu/active", "local/primary"]);
    expect(readFor(state, requests[1]!)?.state).toBe("queued");
    release();
    await Promise.all([batch, duplicate]);
    expect(started).toEqual(["local/active", "wsl:Ubuntu/active", "local/primary", "local/spare"]);
    expect(requests.every(request => readFor(state, request)?.state === "ok")).toBe(true);
  });

  it("drops late replies from changed connections and does not leave progress stuck", async () => {
    let state = await testState();
    const request = { node: state.nodes[0]!, query: isolated };
    let release!: () => void;
    const gate = new Promise<void>(done => { release = done; });
    const manager = createQuotaRequests(() => state, next => { state = next; }, async (n, query) => {
      await gate;
      return targeted(n, query);
    });
    const pending = manager.batch([request], "本机");
    state = { ...state, configRevision: { ...state.configRevision, local: 72 } };
    release();
    await pending;
    expect(readFor(state, request)).toBeUndefined();
    expect(state.quotaReads).toEqual({});
    expect(state.snapshots.local?.quota.data).toBeNull();
  });
});
