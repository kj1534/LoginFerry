import type { Wave3NodeFacts } from "../demoWave3";
import { gatewayGroupKey, isLoopbackGateway } from "../gatewayUrl";
import type { AccountsData, FleetMagpieGateway, MagpieAnnotationsState, NodeCallOutcome, NodeSnapshot, NodeTarget } from "../types";
import { parseAnnotations } from "./annotations";
import { DEMO_ANNOTATIONS_PATH, demoConnectivity, iso } from "./fixtures";
import type { DemoNodeState } from "./fixtures";
import { state } from "./seed";

export function requireString(args: Record<string, unknown>, field: string): string {
  const value = args[field];
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error(`缺少参数 ${field}`);
  }
  return value;
}

export function requireObject<T>(args: Record<string, unknown>, field: string): T {
  const value = args[field];
  if (typeof value !== "object" || value === null) {
    throw new Error(`缺少参数 ${field}`);
  }
  return value as T;
}

export function findNodeState(nodeId: string): DemoNodeState {
  const found = state.nodeStates.get(nodeId);
  if (!found) {
    throw new Error(`未知设备：${nodeId}`);
  }
  return found;
}

export function okOutcome<T>(data: T): NodeCallOutcome<T> {
  return { ok: true, data, error: null, exit_code: 0 };
}

export function failedOutcome<T>(error: string, exitCode: number | null = null): NodeCallOutcome<T> {
  return { ok: false, data: null, error, exit_code: exitCode };
}
export function snapshotOf(entry: DemoNodeState): NodeSnapshot {
  const failure = entry.error;
  const accounts = entry.accounts.accounts;
  const codex = accounts.filter(a => a.provider === "codex");
  entry.status.providers.codex.active = codex.find(a => a.scope === "desktop" && a.active)?.alias ?? null;
  entry.status.providers.agy.active = accounts.find(a => a.provider === "agy" && a.active)?.alias ?? null;
  entry.status.providers.codex.headless_slots = codex.filter(a => a.scope === "headless")
    .map(a => ({ alias: a.alias, codex_home: entry.headless_root + "/" + a.alias }));
  entry.quota.codex = entry.quota.codex.filter(q => codex.some(a => a.scope === q.scope && a.alias === q.alias));
  entry.quota.agy = entry.quota.agy.filter(q => accounts.some(a => a.provider === "agy" && a.alias === q.alias));
  for (const gateway of entry.quota.magpie_gateways ?? []) gateway.annotations = annotationsState().annotations;
  const missing = entry.node.id === "ssh:new-lab"
    && !state.installedAcct.has(entry.node.id) && !entry.node.acct_bin;
  const connectivity = !entry.reachable ? demoConnectivity("unreachable", failure)
    : missing ? demoConnectivity("missing_acct", "未在该设备上找到 acct")
    : demoConnectivity("ready");
  const outcome = <T>(data: T): NodeCallOutcome<T> =>
    connectivity.state === "ready" ? okOutcome(data) : failedOutcome<T>(connectivity.summary ?? "节点不可达");
  return {
    node: entry.node,
    reachable: entry.reachable,
    connectivity,
    host: missing ? null : entry.host,
    status: outcome(entry.status),
    quota: outcome(entry.quota),
    accounts: outcome<AccountsData>(entry.accounts),
    doctor: outcome(entry.doctor),
  };
}

export function enabledStates(): DemoNodeState[] {
  return state.nodes
    .filter((node) => node.enabled)
    .map((node) => findNodeState(node.id));
}

/** 按唯一网关聚合各设备上报的 Magpie 额度：回环网关每台设备各算一个。 */
export function fleetGateways(snapshots: readonly NodeSnapshot[]): FleetMagpieGateway[] {
  const gateways: FleetMagpieGateway[] = [];
  for (const snapshot of snapshots) {
    const data = snapshot.quota.data?.magpie;
    if (data === undefined || data === null) {
      continue;
    }
    const nodeId = snapshot.node.id;
    const key = gatewayGroupKey(data.gateway, nodeId);
    if (key === null) {
      continue;
    }
    const seen = gateways.find((item) => item.key === key);
    if (seen === undefined) {
      gateways.push({
        key,
        gateway: data.gateway,
        gateway_name: data.gateway_name ?? null,
        loopback: isLoopbackGateway(data.gateway),
        node_ids: [nodeId],
        queried_node_id: nodeId,
        data,
      });
    } else if (!seen.node_ids.includes(nodeId)) {
      seen.node_ids.push(nodeId);
    }
  }
  return gateways;
}

export function recordOperation(
  action: string,
  entry: { node: { id: string; name: string } },
  ok: boolean,
  summary: string,
  detail: string | null,
  dryRun = false,
): void {
  state.operations.unshift({
    id: `demo-${state.operations.length + 1}-${Date.now()}`,
    at: iso(),
    action,
    node_id: entry.node.id,
    node_name: entry.node.name,
    dry_run: dryRun,
    ok,
    summary,
    detail,
  });
  state.operations = state.operations.slice(0, 200);
}
export function annotationsState(): MagpieAnnotationsState {
  const path = state.preferences.magpie_annotations_path ?? DEMO_ANNOTATIONS_PATH;
  const text = state.annotationsByPath.get(path) ?? "";
  const parsed = parseAnnotations(text);
  return {
    path: state.preferences.magpie_annotations_path ?? DEMO_ANNOTATIONS_PATH,
    exists: state.annotationsByPath.has(path), text,
    annotations: parsed.annotations,
    error: parsed.error,
  };
}
export function wave3Facts(entry: DemoNodeState): Wave3NodeFacts {
  const accounts = entry.accounts.accounts;
  return {
    node_id: entry.node.id,
    connectivity: snapshotOf(entry).connectivity,
    os: entry.host?.os ?? entry.node.os_hint ?? null,
    codex_aliases: accounts
      .filter((account) => account.provider === "codex" && account.scope === "headless")
      .map((account) => account.alias),
    agy_aliases: accounts
      .filter((account) => account.provider === "agy")
      .map((account) => account.alias),
    headless_root: entry.headless_root,
  };
}

/* ------------------------------ 命令分派 ------------------------------ */

/** 与 Rust `NodeTarget::endpoint()` 逐字一致：只用于核对连接端点，不拼凭据。 */
function endpointOf(target: NodeTarget): string {
  switch (target.kind) {
    case "local":
      return "local";
    case "ssh":
      return target.user ? `${target.user}@${target.host}` : target.host;
    case "wsl":
      return target.user
        ? `wsl://${target.user}@${target.distribution}`
        : `wsl://${target.distribution}`;
  }
}

/** 请求带了 `expected_endpoint` 就先核对：端点变了直接拒绝，与真实 IPC 一致。 */
export function verifyExpectedEndpoint(entry: DemoNodeState, expected: string | null | undefined): void {
  const wanted = expected?.trim() ?? "";
  const prefix = entry.node.os_hint === "wsl-windows" ? "wsl-windows://" : "";
  if (wanted !== "" && prefix + endpointOf(entry.node.target) !== wanted) {
    throw new Error("节点连接目标已变更，请重新预检后再执行切号。");
  }
}
