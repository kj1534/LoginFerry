// 快照仓库的刷新编排：请求序号、名单对账、删除墓碑与异常序号。

import { describe, expect, it } from "vitest";

import type { AccountsData, DoctorCheckKind, DoctorData, FleetMagpieGateway, FleetSnapshot, MagpieQuotaData,
  ManagedNode, NodeCallOutcome, NodeSnapshot, QuotaData, StatusData } from "../lib/types";
import { demoInvoke } from "../lib/demo";
import { deviceVisualStatus } from "../lib/view";
import { healthKey } from "./issueKeys";
import type { SnapshotFetchers } from "./snapshotMerge";
import { createSnapshotStore } from "./snapshotStore";

const local = (id: string, extra: Partial<ManagedNode> = {}): ManagedNode =>
  ({ id, name: id, target: { kind: "local" }, enabled: true, ...extra });

function snapshot(node: ManagedNode,
  options: { reachable?: boolean; failed?: DoctorCheckKind[]; quotaFailed?: boolean } = {},
): NodeSnapshot {
  const reachable = options.reachable ?? true;
  const call = <T,>(data: T): NodeCallOutcome<T> => reachable
    ? { ok: true, data, error: null, exit_code: 0 }
    : { ok: false, data: null, error: "unreachable", exit_code: null };
  const status: StatusData = { providers: { codex: { active: null, headless_slots: [] },
    agy: { active: null }, magpie: { configured: null, gateway: null, error: null } },
    recovery_required: false, pending_transactions: [], services: [], processes: [] };
  const quota: NodeCallOutcome<QuotaData> = options.quotaFailed
    ? { ok: false, data: null, error: "quota 超时", exit_code: null }
    : call<QuotaData>({ codex: [], agy: [], magpie: null });
  const checks = (options.failed ?? []).map((check) =>
    ({ check, status: "fail" as const, message: "", details: null }));
  return { node, reachable, connectivity: { state: reachable ? "ready" : "unreachable", summary: null, technical_details: null }, status: call(status), quota, doctor: call<DoctorData>({ checks }),
    host: reachable ? { hostname: node.id, os: "linux", arch: "x86_64" } : null,
    accounts: call<AccountsData>({ accounts: [] }) };
}

const fleet = (nodes: NodeSnapshot[], gateways: FleetMagpieGateway[] = []): FleetSnapshot => ({ nodes,
  magpie_gateways: gateways,
  generated_at: "2026-12-10T06:00:00Z",
  summary: { total_nodes: nodes.length, online_nodes: nodes.filter((n) => n.reachable).length,
    pending_recovery_nodes: 0, codex_slots_count: 0, agy_accounts_count: 0 } });

/** 给快照装上一份 Magpie 网关读数；`models` 只用来分辨哪一次读数落到了组头上。 */
function withMagpie(snap: NodeSnapshot, gateway: string, models: string[] = []): NodeSnapshot {
  const data: MagpieQuotaData = { gateway, models, quotas: [], annotations: [], error: null };
  snap.quota = { ok: true, data: { codex: [], agy: [], magpie: data, magpie_gateways: [data] },
    error: null, exit_code: 0 };
  return snap;
}

const gatewayEntry = (gateway: string, nodeIds: string[], models: string[]): FleetMagpieGateway => {
  const data: MagpieQuotaData = { gateway, models, quotas: [], annotations: [], error: null };
  return { key: gateway, gateway, gateway_name: null, loopback: false, node_ids: nodeIds,
    queried_node_id: nodeIds[0] ?? null, data };
};

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((done, fail) => { resolve = done; reject = fail; });
  return { promise, resolve, reject };
}

/** 两次请求各自的收口句柄：`next()` 按调用顺序发出挂起的 Promise。 */
function pending<T>() {
  const items = [deferred<T>(), deferred<T>()];
  return { first: items[0]!, second: items[1]!, next: () => items.shift()!.promise };
}

/** 默认无设备、空名单；每个用例只覆盖自己关心的取数入口。 */
const makeStore = (overrides: Partial<SnapshotFetchers> = {}) => createSnapshotStore({
  fetchNodes: async () => [],
  fetchAll: async () => fleet([]),
  fetchNode: async (id) => snapshot(local(id)),
  ...overrides,
});

const ids = (store: ReturnType<typeof makeStore>): string[] =>
  store.getState().nodes.map((node) => node.id);

describe("snapshotStore", () => {
  it("refreshes enabled state without quota RPCs or refreshing cached timestamps", async () => {
    const calls: string[] = [];
    const nodes = [local("on"), local("off", { enabled: false })];
    const store = makeStore({
      fetchNodes: async () => nodes,
      fetchAll: async () => { throw Error("unexpected fleet query"); },
      fetchNode: async () => { throw Error("unexpected quota query"); },
      fetchNodeState: async id => {
        calls.push(id);
        const read = snapshot(local(id), { quotaFailed: true });
        read.status.data!.providers.agy.active = "new";
        return read;
      },
    });
    await store.refreshAllState();
    expect(calls).toEqual(["on"]);
    const fresh = store.getState().snapshots.on!;
    expect(fresh.retainedQuotaAt).toBeNull();
    expect(deviceVisualStatus(fresh).status).toBe("online");
    const original = withMagpie(snapshot(nodes[0]!), "https://gw.test", ["model"]);
    store.applyUpsert({ nodes, snapshot: original });
    const seen = store.getState().updatedAt.on;
    await store.refreshAllState();
    await store.refreshNodeState("on");
    const result = store.getState();
    expect(result.snapshots.on?.retainedQuotaAt).toBe(seen);
    expect(result.lastOnlineSnapshots.on?.at).toBe(seen);
    expect(result.snapshots.on?.status.data?.providers.agy.active).toBe("new");
    expect(result.snapshots.on?.quota.data?.magpie?.models).toEqual(["model"]);
    expect(result.fleetError).toBeNull();
    expect(result.lastUpdatedAt).toBeNull();
  });

  it("invalidates only the reauthenticated slot and removes stale aliases from online and offline data", async () => {
    const read = await demoInvoke<NodeSnapshot>("refresh_node", { node_id: "local" });
    const next = structuredClone(read);
    const list = next.accounts.data!;
    if ("accounts" in list) list.accounts = list.accounts.filter(a => a.alias !== "spare");
    next.quota = { ok: false, error: "not requested", data: null, exit_code: null };
    const store = makeStore({ fetchNodeState: async () => next });
    store.applyUpsert({ nodes: [read.node], snapshot: read });
    await store.refreshNodeState("local", { provider: "codex", alias: "primary", scope: "desktop" });
    const result = store.getState();
    for (const current of [result.snapshots.local, result.lastOnlineSnapshots.local?.snapshot]) {
      const data = current!.quota.data!;
      expect(data.codex.filter(row => row.alias === "primary").map(row => row.scope)).toEqual(["headless"]);
      expect(data.agy.some(row => row.alias === "spare")).toBe(false);
    }
    expect(read.quota.data!.codex.filter(row => row.alias === "primary")).toHaveLength(2);
  });

  it("discards a delayed state-only read after a new full reading or endpoint edit", async () => {
    const pending = deferred<NodeSnapshot>();
    const store = makeStore({ fetchNodeState: () => pending.promise });
    store.applyNodes([local("a")]);
    const stale = store.refreshNodeState("a");
    await store.refreshNode("a");
    pending.resolve(snapshot(local("a"), { quotaFailed: true }));
    expect(await stale).toEqual({ kind: "superseded" });
    expect(store.getState().snapshots.a?.quota.ok).toBe(true);
    store.applyNodes([local("a", { acct_bin: "another" })]);
    expect((await store.refreshNodeState("a")).kind).toBe("failed");
    expect(store.getState().lastOnlineSnapshots.a).toBeUndefined();
  });

  it("bumps the epoch on snapshot writes, config updates and deletion", async () => {
    const store = makeStore();
    store.applyNodes([local("a")]);
    const start = store.getNodeEpoch("a");
    await store.refreshNode("a");
    expect(store.getNodeEpoch("a")).toBe(start + 1);
    expect(store.getState().snapshots["a"]?.reachable).toBe(true);
    // 改名也要作废在途请求，但旧快照仍属于这台设备。
    store.applyNodes([local("a", { name: "改名" })]);
    expect(store.getNodeEpoch("a")).toBe(start + 2);
    expect(store.getState().snapshots["a"]).toBeDefined();
    // 连接方式变了，旧快照立即作废。
    store.applyNodes([local("a", { name: "改名", target: { kind: "ssh", host: "office" } })]);
    expect(store.getNodeEpoch("a")).toBe(start + 3);
    expect(store.getState().snapshots["a"]).toBeUndefined();
    store.applyNodes([]);
    expect(store.getNodeEpoch("a")).toBe(start + 4);
  });

  it("keeps every listNodes node, disabled snapshots and no stale overwrite", async () => {
    const queue = pending<FleetSnapshot>();
    const store = makeStore({
      fetchNodes: async () => [local("on"), local("off", { enabled: false })],
      fetchAll: queue.next,
    });
    store.applyNodes([local("on"), local("off", { enabled: false })]);
    await store.refreshNode("off");
    const stale = store.refreshAll();
    const fresh = store.refreshAll();
    queue.second.resolve(fleet([snapshot(local("on", { name: "新结果" }))]));
    await fresh;
    queue.first.resolve(fleet([snapshot(local("on", { name: "旧结果" }))]));
    await stale;
    // 名单包含禁用设备；迟到的旧响应不能覆盖新结果，禁用设备的旧快照仍然保留。
    expect(ids(store)).toEqual(["on", "off"]);
    expect(store.getState().snapshots["on"]?.node.name).toBe("新结果");
    expect(store.getState().snapshots["off"]).toBeDefined();
    expect(store.getState()).toMatchObject({ loading: false, refreshing: false, fleetError: null });
    expect(store.getState().nodeErrors).toEqual({});
  });

  it("never lets a slow refreshAll overwrite a newer refreshNode", async () => {
    const nodes = deferred<ManagedNode[]>();
    const all = deferred<FleetSnapshot>();
    const single = deferred<NodeSnapshot>();
    const store = makeStore({ fetchNodes: () => nodes.promise, fetchAll: () => all.promise,
      fetchNode: () => single.promise });
    store.applyNodes([local("a")]);
    const slow = store.refreshAll();
    const fast = store.refreshNode("a");
    single.resolve(snapshot(local("a", { name: "单设备" })));
    await fast;
    nodes.resolve([local("a")]);
    all.resolve(fleet([snapshot(local("a", { name: "全量" }))]));
    await slow;
    expect(store.getState().snapshots["a"]?.node.name).toBe("单设备");
    expect(store.getState().refreshing).toBe(false);
  });

  it("never lets a stale refreshAll failure clobber the newer result", async () => {
    const queue = pending<FleetSnapshot>();
    const store = makeStore({ fetchNodes: async () => [local("a")], fetchAll: queue.next });
    store.applyNodes([local("a")]);
    const stale = store.refreshAll();
    const fresh = store.refreshAll();
    queue.second.resolve(fleet([snapshot(local("a", { name: "新结果" }))]));
    await fresh;
    queue.first.reject(new Error("旧刷新失败"));
    await stale;
    // 旧刷新的错误与空结果都不能落到新数据上。
    expect(store.getState()).toMatchObject({ fleetError: null, refreshing: false });
    expect(store.getState().nodeErrors).toEqual({});
    expect(ids(store)).toEqual(["a"]);
    expect(store.getState().snapshots["a"]?.node.name).toBe("新结果");
  });

  it("does not resurrect a device deleted while refreshAll is in flight", async () => {
    const nodes = deferred<ManagedNode[]>();
    const all = deferred<FleetSnapshot>();
    const store = makeStore({ fetchNodes: () => nodes.promise, fetchAll: () => all.promise });
    store.applyNodes([local("a"), local("b")]);
    const slow = store.refreshAll();
    store.applyNodes([local("a")]);
    nodes.resolve([local("a"), local("b")]);
    all.resolve(fleet([snapshot(local("a")), snapshot(local("b"))]));
    await slow;
    expect(ids(store)).toEqual(["a"]);
    expect(store.getState().snapshots["b"]).toBeUndefined();

    // 刷新期间新增又删除的设备同样不复活：它在开始时还不在名单里。
    const later = deferred<ManagedNode[]>();
    const laterAll = deferred<FleetSnapshot>();
    const added = makeStore({ fetchNodes: () => later.promise, fetchAll: () => laterAll.promise });
    const racing = added.refreshAll();
    added.applyNodes([local("ghost")]);
    added.applyNodes([]);
    later.resolve([local("ghost")]);
    laterAll.resolve(fleet([snapshot(local("ghost"))]));
    await racing;
    expect(ids(added)).toEqual([]);
    expect(added.getState().snapshots["ghost"]).toBeUndefined();
  });

  it("commits the authoritative roster when only the fleet refresh fails", async () => {
    const store = makeStore({
      fetchNodes: async () => [local("on"), local("off", { enabled: false })],
      fetchAll: async () => {
        throw new Error("fleet boom");
      },
    });
    store.applyNodes([local("on"), local("off", { enabled: false })]);
    await store.refreshNode("off");
    await store.refreshAll();
    // 全量快照失败只影响快照，权威名单（含禁用设备）照样落地。
    expect(ids(store)).toEqual(["on", "off"]);
    expect(store.getState().snapshots["off"]).toBeDefined();
    expect(store.getState()).toMatchObject({ fleetError: "fleet boom", refreshing: false });
    expect(store.getState().nodeErrors).toEqual({ on: "fleet boom" });
  });

  it("discards stale refreshNode responses by seq and by connection change", async () => {
    const queue = pending<NodeSnapshot>();
    const store = makeStore({ fetchNode: queue.next });
    store.applyNodes([local("a")]);
    const stale = store.refreshNode("a");
    const fresh = store.refreshNode("a");
    queue.second.resolve(snapshot(local("a", { name: "新结果" })));
    await fresh;
    queue.first.resolve(snapshot(local("a", { name: "旧结果" })));
    await stale;
    expect(store.getState().snapshots["a"]?.node.name).toBe("新结果");

    const inFlight = deferred<NodeSnapshot>();
    const racingStore = makeStore({ fetchNode: () => inFlight.promise });
    racingStore.applyNodes([local("b")]);
    const racing = racingStore.refreshNode("b");
    racingStore.applyNodes([local("b", { target: { kind: "wsl", distribution: "Ubuntu" } })]);
    inFlight.resolve(snapshot(local("b")));
    await racing;
    expect(racingStore.getState().snapshots["b"]).toBeUndefined();
  });

  it("keeps the last usable online snapshot for offline and quota-failed reads", async () => {
    let offline = false;
    let quotaFailed = false;
    const store = makeStore({
      fetchNode: async (id) => snapshot(local(id), { reachable: !offline, quotaFailed }),
    });
    store.applyNodes([local("a")]);
    await store.refreshNode("a");
    const online = store.getState().lastOnlineSnapshots["a"];
    expect(online?.snapshot.reachable).toBe(true);
    offline = true;
    await store.refreshNode("a");
    // 真实离线快照负责禁用写操作与告警，回退记录保留最后一次在线数据。
    expect(store.getState().snapshots["a"]?.reachable).toBe(false);
    expect(store.getState().lastOnlineSnapshots["a"]?.snapshot).toBe(online?.snapshot);
    offline = false;
    quotaFailed = true;
    await store.refreshNode("a");
    // 在线但额度没读到：新快照照样入库，回退记录不能被空读数顶掉。
    expect(store.getState().snapshots["a"]?.quota.ok).toBe(false);
    expect(store.getState().lastOnlineSnapshots["a"]?.snapshot).toBe(online?.snapshot);

    // 仅带失败 AGY 条目的可达快照同样不算可用读数，不得覆盖已有缓存。
    const failedAgy = snapshot(local("a"), { reachable: true, quotaFailed: false });
    failedAgy.quota = {
      ok: true,
      data: {
        codex: [],
        agy: [{ alias: "active", active: true, source: "agy_usage_cli", agy_version: null,
          snapshot_at: null, buckets: { gemini_5h: null, gemini_weekly: null, third_party_5h: null, third_party_weekly: null },
          error: { code: "FAILED", message: "agy err", details: null } }],
        magpie: null,
      },
      error: null, exit_code: 0,
    };
    const agyStore = makeStore({ fetchNode: async () => failedAgy });
    agyStore.applyNodes([local("a")]);
    await agyStore.refreshNode("a");
    expect(agyStore.getState().lastOnlineSnapshots["a"]).toBeUndefined();
  });

  it("keeps a single reading until a newer fleet result exists and preserves readded nodes", async () => {
    const one = deferred<NodeSnapshot>();
    const all = deferred<FleetSnapshot>();
    const roster = deferred<ManagedNode[]>();
    const store = makeStore({
      fetchNode: () => one.promise,
      fetchAll: () => all.promise,
      fetchNodes: () => roster.promise,
    });
    store.applyNodes([local("a")]);
    const oldOne = store.refreshNode("a");
    const newAll = store.refreshAll();
    one.resolve(snapshot(local("a", { name: "旧单设备" })));
    await oldOne;
    expect(store.getState().snapshots["a"]?.node.name).toBe("旧单设备");

    store.applyNodes([]);
    store.applyNodes([local("a", { name: "删后重加" })]);
    roster.resolve([]);
    all.resolve(fleet([]));
    await newAll;
    expect(store.getState().nodes.map((n) => n.name)).toEqual(["删后重加"]);
  });

  it("numbers an issue key each time it appears again", async () => {
    let failing = true;
    const store = makeStore({
      fetchNode: async (id) => snapshot(local(id), { failed: failing ? ["codex_binary"] : [] }),
    });
    store.applyNodes([local("a")]);
    const key = healthKey("a", "codex_binary");
    await store.refreshNode("a");
    expect(store.getState().issueEpochs[key]).toBe(1);
    expect(store.getState().activeIssueKeys).toEqual([key]);
    failing = false;
    await store.refreshNode("a");
    expect(store.getState().activeIssueKeys).toEqual([]);
    expect(store.getState().issueEpochs[key]).toBe(1);
    failing = true;
    await store.refreshNode("a");
    // 消失后复发：同一把键拿到第 2 次，界面可以当成新一轮提醒。
    expect(store.getState().issueEpochs[key]).toBe(2);
  });

  it("keeps refreshing accurate while several requests are in flight", async () => {
    const queue = pending<NodeSnapshot>();
    const store = makeStore({ fetchNode: queue.next });
    store.applyNodes([local("a"), local("b")]);
    const one = store.refreshNode("a");
    const two = store.refreshNode("b");
    expect(store.getState().refreshing).toBe(true);
    queue.first.resolve(snapshot(local("a")));
    await one;
    expect(store.getState().refreshing).toBe(true);
    queue.second.resolve(snapshot(local("b")));
    await two;
    expect(store.getState().refreshing).toBe(false);
  });

  it("reports refresh failures without leaving refreshing stuck", async () => {
    const store = makeStore({
      fetchNode: async () => {
        throw new Error("boom");
      },
    });
    store.applyNodes([local("a")]);
    await store.refreshNode("a");
    expect(store.getState()).toMatchObject({ fleetError: null, refreshing: false, loading: false });
    expect(store.getState().nodeErrors).toEqual({ a: "boom" });
  });

  it("keeps the unique Magpie gateways reported by the fleet refresh", async () => {
    const gateway: FleetMagpieGateway = {
      key: "http://10.20.0.5:3425/v1",
      gateway: "http://10.20.0.5:3425/v1",
      gateway_name: "Office",
      loopback: false,
      node_ids: ["a"],
      queried_node_id: "a",
      data: { gateway: "http://10.20.0.5:3425/v1", models: [], quotas: [], annotations: [], error: null },
    };
    const store = makeStore({
      fetchNodes: async () => [local("a")],
      fetchAll: async () => ({ ...fleet([snapshot(local("a"))]), magpie_gateways: [gateway] }),
    });
    store.applyNodes([local("a")]);
    await store.refreshAll();
    expect(store.getState().fleetMagpieGateways).toEqual([gateway]);

    // 全量刷新失败时不清空上一次的唯一网关列表；从未成功过则是空数组。
    const failing = makeStore({
      fetchNodes: async () => [local("a")],
      fetchAll: async () => {
        throw new Error("fleet boom");
      },
    });
    failing.applyNodes([local("a")]);
    await failing.refreshAll();
    expect(failing.getState().fleetMagpieGateways).toEqual([]);
  });

  it("merges single-node gateway readings and keeps them over a slower refreshAll", async () => {
    const gateway = "http://10.20.0.5:3425/v1";
    const single = deferred<NodeSnapshot>();
    const all = deferred<FleetSnapshot>();
    const store = makeStore({ fetchNodes: async () => [local("a")], fetchAll: () => all.promise,
      fetchNode: () => single.promise });
    store.applyNodes([local("a")]);
    const slow = store.refreshAll();
    const fast = store.refreshNode("a");
    single.resolve(withMagpie(snapshot(local("a")), gateway, ["单设备新读数"]));
    await fast;
    // 单设备刷新也要让唯一网关列表跟上这台设备的读数。
    expect(store.getState().fleetMagpieGateways).toHaveLength(1);
    expect(store.getState().fleetMagpieGateways[0]?.data.models).toEqual(["单设备新读数"]);
    expect(store.getState().fleetMagpieGateways[0]?.queried_node_id).toBe("a");

    all.resolve(fleet([withMagpie(snapshot(local("a")), gateway, ["全量旧读数"])],
      [gatewayEntry(gateway, ["a"], ["全量旧读数"])]));
    await slow;
    // 全量刷新开始得更早：它带来的旧读数不能盖掉之后收口的单设备读数。
    expect(store.getState().fleetMagpieGateways[0]?.data.models).toEqual(["单设备新读数"]);
    expect(store.getState().fleetMagpieGateways[0]?.queried_node_id).toBe("a");

    // 设备被删除后，只属于它的网关条目一并消失。
    store.applyNodes([]);
    expect(store.getState().fleetMagpieGateways).toEqual([]);
  });

  it("drops stale baseline gateways when a device connection changes mid-flight", async () => {
    const oldGateway = "http://10.20.0.5:3425/v1";
    const edited = { ...local("a"), target: { kind: "ssh" as const, host: "new-host" } };
    const all = deferred<FleetSnapshot>();
    let nodes = [local("a")];
    const store = makeStore({ fetchNodes: async () => nodes, fetchAll: () => all.promise });
    store.applyNodes(nodes);
    const pending = store.refreshAll();

    nodes = [edited];
    store.applyNodes(nodes);
    all.resolve(fleet([withMagpie(snapshot(local("a")), oldGateway)],
      [gatewayEntry(oldGateway, ["a"], [])]));
    await pending;
    expect(store.getState().snapshots.a).toBeUndefined();
    expect(store.getState().fleetMagpieGateways).toEqual([]);
  });

  it("bumps the operations version and shares one background notice", () => {
    const store = makeStore();
    expect(store.getState().operationsVersion).toBe(0);
    store.bumpOperationsVersion();
    expect(store.getState().operationsVersion).toBe(1);
    store.setBackgroundNotice({ tone: "ok", text: "预热完成",
      items: [{ label: "primary", ok: true, detail: "5 小时剩 80%" }] });
    const first = store.getState().backgroundNotice?.id ?? 0;
    expect(store.getState().backgroundNotice).toMatchObject({ tone: "ok", text: "预热完成" });
    expect(store.getState().backgroundNotice?.items?.[0]?.label).toBe("primary");
    store.setBackgroundNotice({ tone: "danger", text: "预热失败" });
    expect(store.getState().backgroundNotice?.id).toBe(first);
    store.clearBackgroundNotice();
    expect(store.getState().backgroundNotice?.id).toBe(first + 1);
    expect(store.getState().backgroundNotice?.items).toBeUndefined();
    store.clearBackgroundNotice();
    expect(store.getState().backgroundNotice).toBeNull();
  });
});

it("applies an upsert snapshot immediately and preserves it against older refreshes", async () => {
  const intended = local("a");
  const stale = deferred<NodeSnapshot>();
  const store = createSnapshotStore({
    fetchNodes: async () => [intended], fetchAll: async () => fleet([]),
    fetchNode: () => stale.promise,
  });
  store.applyNodes([intended]);
  const reading = store.refreshNode("a");
  const saved = { ...intended, name: "演示设备" };
  const observed = snapshot(saved);
  store.applyUpsert({ nodes: [saved], snapshot: observed });
  expect(store.getState().nodes).toEqual([saved]);
  expect(store.getState().snapshots["a"]).toBe(observed);
  stale.resolve(snapshot(intended));
  await reading;
  expect(store.getState().snapshots["a"]).toBe(observed);
  store.applyUpsert({ nodes: [{ ...saved, enabled: false }], snapshot: null });
  expect(store.getState().nodes[0]?.enabled).toBe(false);
});

describe("roster identity and partial refreshes", () => {
  const changed = local("a", { target: { kind: "ssh", host: "new.example" }, name: "changed" });
  it("accepts a configuration from list_nodes and replaces the old cache", async () => {
    const store = makeStore({ fetchNodes: async () => [changed], fetchAll: async () => fleet([snapshot(changed)]) });
    store.applyUpsert({ nodes: [local("a")], snapshot: snapshot(local("a")) });
    const revision = store.getState().configRevision.a;
    await store.refreshAll();
    expect(store.getState().nodes).toEqual([changed]);
    expect(store.getState().configRevision.a).toBe(revision + 1);
    expect(store.getState().lastOnlineSnapshots.a.snapshot.node).toEqual(changed);
    expect(store.getState().lastUpdatedAt).not.toBeNull();
  });

  it.each([changed, local("other")])("refuses a mismatched single observation", async wrong => {
    const store = makeStore({ fetchNode: async () => snapshot(wrong) });
    store.applyNodes([local("a")]);
    expect((await store.refreshNode("a")).kind).toBe("failed");
    expect(store.getState().snapshots).toEqual({});
    expect(store.getState().nodeErrors.a).toBeTruthy();
  });

  it("keeps a late valid single read when a later fleet misses the node", async () => {
    const single = deferred<NodeSnapshot>();
    const store = makeStore({ fetchNodes: async () => [local("a")], fetchAll: async () => fleet([]),
      fetchNode: () => single.promise });
    store.applyNodes([local("a")]);
    const pending = store.refreshNode("a");
    await store.refreshAll();
    expect(store.getState().lastUpdatedAt).toBeNull();
    single.resolve(snapshot(local("a")));
    expect((await pending).kind).toBe("updated");
    expect(store.getState().nodeErrors).toEqual({});
    expect(store.getState().lastUpdatedAt).toBeNull();
  });

  it("keeps errors scoped and marks failed old data read-only", async () => {
    const store = makeStore({ fetchNode: async id => {
      if (id === "a") throw new Error("failed a");
      return snapshot(local(id));
    } });
    store.applyUpsert({ nodes: [local("a"), local("b")], snapshot: snapshot(local("a")) });
    expect(await store.refreshNode("a")).toEqual({ kind: "failed", error: "failed a" });
    await store.refreshNode("b");
    expect(store.getState().snapshots.a.refreshError).toBe("failed a");
    expect(store.getState().nodeErrors).toEqual({ a: "failed a" });
  });

  it("keeps a concurrent roster deletion when an older write returns the full list", async () => {
    const store = makeStore({
      fetchNodes: async () => [local("a")], fetchAll: async () => fleet([snapshot(local("a"))]),
    });
    store.applyNodes([local("a"), local("b")]);
    const gate = deferred<void>();
    const update = store.mutateRoster(async apply => {
      await gate.promise;
      apply({ nodes: [changed, local("b")], snapshot: snapshot(changed) });
    });
    await Promise.resolve();
    await store.refreshAll();
    gate.resolve();
    await update;
    expect(store.getState().nodes).toEqual([changed]);
    expect(store.getState().snapshots.a.node).toEqual(changed);
    expect(store.getState().snapshots.b).toBeUndefined();
  });

  it("serializes inspection and deletion, and recovers the queue after rejection", async () => {
    const store = makeStore();
    const gate = deferred<void>();
    const order: string[] = [];
    const update = store.mutateRoster(async () => {
      order.push("update");
      await gate.promise;
      store.applyUpsert({ nodes: [changed, local("b")], snapshot: snapshot(changed) });
    });
    const failure = store.mutateRoster(async () => { throw new Error("rejected"); }).catch(() => order.push("failed"));
    const remove = store.mutateRoster(async () => {
      order.push("remove");
      store.applyNodes(store.getState().nodes.filter(n => n.id !== "b"));
    });
    await Promise.resolve();
    expect(order).toEqual(["update"]);
    gate.resolve();
    await Promise.all([update, failure, remove]);
    expect(ids(store)).toEqual(["a"]);
    expect(order).toEqual(["update", "failed", "remove"]);
  });

  it("does not let the same ID with a new endpoint accept a late old response", async () => {
    const gate = deferred<NodeSnapshot>();
    const store = makeStore({ fetchNode: () => gate.promise });
    store.applyNodes([local("a")]);
    const old = store.refreshNode("a");
    store.applyNodes([]);
    store.applyNodes([changed]);
    gate.resolve(snapshot(local("a")));
    expect((await old).kind).toBe("superseded");
    expect(store.getState().snapshots.a).toBeUndefined();
  });
});
