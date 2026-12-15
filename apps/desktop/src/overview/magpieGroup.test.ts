import { describe, expect, it } from "vitest";

import { gatewayGroupKey, isLoopbackGateway, normalizeGatewayUrl } from "../lib/gatewayUrl";
import type {
  FleetMagpieGateway,
  MagpieQuotaData,
  ManagedNode,
  NodeCallOutcome,
  NodeSnapshot,
  QuotaData,
  StatusData,
} from "../lib/types";
import { findTightest } from "./TightestWindow";
import { gatewayLabel, magpieGatewayGroups, reconcileGateways } from "./magpieGroup";

const node = (id: string): ManagedNode => ({ id, name: id, target: { kind: "local" }, enabled: true });

function magpie(gateway: string, name?: string): MagpieQuotaData {
  return {
    gateway,
    ...(name === undefined ? {} : { gateway_name: name }),
    models: [],
    quotas: [],
    annotations: [],
    error: null,
  };
}

function snapshot(id: string, gateways: MagpieQuotaData[], reachable = true): NodeSnapshot {
  const quota: QuotaData = {
    codex: [],
    agy: [],
    magpie: gateways[0] ?? null,
    magpie_gateways: gateways,
  };
  const status: StatusData = {
    providers: {
      codex: { active: null, headless_slots: [] },
      agy: { active: null },
      magpie: { configured: true, gateway: gateways[0]?.gateway ?? null, error: null },
    },
    recovery_required: false,
    pending_transactions: [],
    services: [],
    processes: [],
  };
  const call = <T,>(data: T): NodeCallOutcome<T> =>
    reachable
      ? { ok: true, data, error: null, exit_code: 0 }
      : { ok: false, data: null, error: "offline", exit_code: null };
  return {
    node: node(id),
    reachable,
    connectivity: { state: reachable ? "ready" : "unreachable", summary: null, technical_details: null },
    host: null,
    status: call(status),
    quota: call<QuotaData>(quota),
    accounts: { ok: true, data: { accounts: [] }, error: null, exit_code: 0 },
    doctor: { ok: true, data: { checks: [] }, error: null, exit_code: 0 },
  };
}

const SHARED = "http://10.0.0.5:3425/v1";
const LOOPBACK = "http://127.0.0.1:3425/v1";

describe("gateway url", () => {
  it("lowercases the host and drops default ports, trailing slashes and query strings", () => {
    expect(normalizeGatewayUrl("HTTP://Magpie.Example.COM:80/v1/")).toBe("http://magpie.example.com/v1");
    expect(normalizeGatewayUrl("https://magpie.example.com:443")).toBe("https://magpie.example.com");
    expect(normalizeGatewayUrl("http://10.0.0.5:3425/v1?token=1#top")).toBe(SHARED);
    expect(normalizeGatewayUrl("http://user:pass@10.0.0.5/v1")).toBeNull();
    expect(normalizeGatewayUrl("ftp://10.0.0.5/v1")).toBeNull();
    expect(normalizeGatewayUrl("not a url")).toBeNull();
  });

  it("treats localhost, 127.x.x.x and ::1 as loopback only", () => {
    expect(isLoopbackGateway("http://localhost:3425/v1")).toBe(true);
    expect(isLoopbackGateway("http://127.0.0.1:3425/v1")).toBe(true);
    expect(isLoopbackGateway("http://127.9.8.7/v1")).toBe(true);
    expect(isLoopbackGateway("http://[::1]:3425/v1")).toBe(true);
    expect(isLoopbackGateway(SHARED)).toBe(false);
    expect(isLoopbackGateway("http://magpie.example.com/v1")).toBe(false);
  });

  it("scopes loopback gateways to their own device", () => {
    expect(gatewayGroupKey(LOOPBACK, "local")).toBe(`local::${LOOPBACK}`);
    expect(gatewayGroupKey(SHARED, "local")).toBe(SHARED);
    expect(gatewayGroupKey(SHARED, "wsl")).toBe(SHARED);
  });
});

describe("magpieGatewayGroups", () => {
  it("merges a shared gateway across devices and keeps loopback ones apart", () => {
    const result = magpieGatewayGroups({
      nodes: [node("local"), node("wsl"), node("office")],
      snapshots: {
        local: snapshot("local", [magpie(LOOPBACK, "本机")]),
        wsl: snapshot("wsl", [magpie(SHARED, "Office")]),
        // 末尾斜杠与默认端口写法不同，归一化后仍属于同一个网关。
        office: snapshot("office", [magpie(`${SHARED}/`)]),
      },
      fleetMagpieGateways: [],
    });

    expect(result.groups).toHaveLength(2);
    expect(result.notConnectedCount).toBe(0);
    const shared = result.groups.find((group) => group.gateway === SHARED);
    expect(shared?.nodes.map((item) => item.id)).toEqual(["wsl", "office"]);
    expect(shared?.gatewayName).toBe("Office");
    expect(shared?.loopback).toBe(false);
    expect(gatewayLabel(shared!)).toBe(`Office · ${SHARED}`);
    const loopback = result.groups.find((group) => group.loopback);
    expect(loopback?.nodes.map((item) => item.id)).toEqual(["local"]);
  });

  it("takes the queried device and the gateway name from the fleet payload", () => {
    const entry: FleetMagpieGateway = {
      key: SHARED,
      gateway: SHARED,
      gateway_name: "Office",
      loopback: false,
      node_ids: ["wsl", "office"],
      queried_node_id: "wsl",
      data: magpie(SHARED, "Office"),
    };
    const result = magpieGatewayGroups({
      nodes: [node("wsl"), node("office"), node("local"), node("lab")],
      snapshots: {
        wsl: snapshot("wsl", [magpie(SHARED)]),
        office: snapshot("office", [magpie(SHARED)]),
        local: snapshot("local", [], false),
      },
      fleetMagpieGateways: [entry],
    });

    expect(result.groups.map((group) => group.key)).toEqual([SHARED]);
    expect(result.groups[0]?.queriedNode?.id).toBe("wsl");
    expect(gatewayLabel(result.groups[0]!)).toBe(`Office · ${SHARED}`);
    // 读过快照却没有额度的设备才算「未接入」；还没读到快照的设备不计数。
    expect(result.notConnectedCount).toBe(1);
  });

  it("prefers the freshest reading from the device that produced it", () => {
    const stale: FleetMagpieGateway = {
      key: SHARED,
      gateway: SHARED,
      gateway_name: "Office",
      loopback: false,
      node_ids: ["wsl"],
      queried_node_id: "wsl",
      data: { ...magpie(SHARED, "Office"), models: ["旧读数"] },
    };
    const refreshed = snapshot("wsl", [{ ...magpie(SHARED), models: ["新读数"] }]);
    const result = magpieGatewayGroups({
      nodes: [node("wsl")],
      snapshots: { wsl: refreshed },
      fleetMagpieGateways: [stale],
    });

    expect(result.groups).toHaveLength(1);
    expect(result.groups[0]?.data.models).toEqual(["新读数"]);
    // 全量刷新里已经知道的网关名不会被丢掉。
    expect(result.groups[0]?.gatewayName).toBe("Office");
  });

  it("never lets a failed node reading replace a healthy fleet reading", () => {
    const healthy: FleetMagpieGateway = {
      key: SHARED, gateway: SHARED, gateway_name: "Office", loopback: false,
      node_ids: ["wsl", "office"], queried_node_id: "wsl", data: magpie(SHARED, "Office"),
    };
    const failed = snapshot("office", [
      { ...magpie(SHARED), error: { code: "FAILED", message: "连不上", details: null } },
    ]);
    const result = magpieGatewayGroups({
      nodes: [node("wsl"), node("office")],
      snapshots: { office: failed },
      fleetMagpieGateways: [healthy],
    });

    expect(result.groups).toHaveLength(1);
    expect(result.groups[0]?.error).toBe(false);
    expect(result.groups[0]?.data.error).toBeNull();
    expect(result.groups[0]?.queriedNode.id).toBe("wsl");
  });

  it("counts only devices with a snapshot and no gateway of their own", () => {
    const entry: FleetMagpieGateway = {
      key: SHARED, gateway: SHARED, loopback: false,
      node_ids: ["wsl", "office"], queried_node_id: "wsl", data: magpie(SHARED),
    };
    const result = magpieGatewayGroups({
      nodes: [node("wsl"), node("office"), node("idle"), node("unset"), node("pending")],
      snapshots: {
        wsl: snapshot("wsl", [magpie(SHARED)]),
        // 共享网关的备机被后端跳过：没有自己的读数，但它属于这个网关组。
        office: snapshot("office", []),
        idle: snapshot("idle", []),
        // 未配置 Magpie 的设备会报一个空地址。
        unset: snapshot("unset", [magpie("")]),
        // pending 还没有快照：不算「未接入」。
      },
      fleetMagpieGateways: [entry],
    });

    expect(result.groups[0]?.nodes.map((item) => item.id)).toEqual(["wsl", "office"]);
    expect(result.notConnectedCount).toBe(2);
  });

  it("preserves healthy gateway readings when a single-node refresh hits a config error", () => {
    const existing: FleetMagpieGateway = {
      key: SHARED, gateway: SHARED, gateway_name: "Office", loopback: false,
      node_ids: ["wsl"], queried_node_id: "wsl", data: magpie(SHARED, "Office"),
    };
    const broken = snapshot("wsl", [{
      ...magpie(""),
      error: { code: "INVALID_CONFIG", message: "bad toml", details: null },
    }]);
    const next = reconcileGateways([existing], broken);
    expect(next).toEqual([existing]);
  });

  it("falls back to the single magpie field for older payloads", () => {
    const legacy = snapshot("local", [magpie(LOOPBACK)]);
    delete legacy.quota.data?.magpie_gateways;
    const result = magpieGatewayGroups({
      nodes: [node("local")],
      snapshots: { local: legacy },
      fleetMagpieGateways: [],
    });
    expect(result.groups).toHaveLength(1);
    expect(result.groups[0]?.gatewayName).toBeNull();
    expect(gatewayLabel(result.groups[0]!)).toBe(LOOPBACK);
  });
});

it("uses the lowest primary reading before considering secondary windows", () => {
  const data = magpie(SHARED, "Demo gateway");
  const alternative = { name: "burst", used: 99, remaining: 1, limit: 100, unit: "%", display: "", resets_at: null, aside: true };
  const primary = { ...alternative, name: "weekly", used: 70, remaining: 30, aside: false };
  data.quotas = [{ provider: "demo", name: "Demo model", kind: "demo", plan: null, read_at: null,
    windows: [alternative, primary], error: null }];
  const groups = () => magpieGatewayGroups({ nodes: [node("demo")], snapshots: { demo: snapshot("demo", [data]) }, fleetMagpieGateways: [] }).groups;
  expect(findTightest(groups())).toMatchObject({ model: "Demo model", pct: 30, window: { name: "weekly" } });
  data.quotas[0]!.windows = [alternative];
  expect(findTightest(groups())).toMatchObject({ pct: 1, window: { name: "burst" } });
});

it("picks the freshest valid read_at across devices and reports its real source", () => {
  const reading = (at: string) => ({ ...magpie(SHARED), quotas: [
    { provider: "demo", name: "demo", plan: null, kind: "quota", windows: [], error: null, read_at: at },
  ] });
  const old = reading("2026-12-11T00:00:00Z"), fresh = reading("2026-12-12T00:00:00Z");
  const entry = { key: SHARED, gateway: SHARED, loopback: false, node_ids: ["a", "b"], queried_node_id: "a", data: old };
  const grouped = magpieGatewayGroups({ nodes: [node("a"), node("b")],
    snapshots: { a: snapshot("a", [old]), b: snapshot("b", [fresh]) }, fleetMagpieGateways: [entry] });
  expect(grouped.groups[0].queriedNode.id).toBe("b");
  expect(reconcileGateways([{ ...entry, data: fresh }], snapshot("b", [old]))[0].data).toEqual(fresh);
});
