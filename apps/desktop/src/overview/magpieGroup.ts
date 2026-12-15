// Magpie 分组：把「每台设备各报一份」的额度聚合成按唯一网关分块展示的列表，
// 并把单设备刷新得到的新读数并入全量刷新聚合出的唯一网关列表。
//
// 去重键与 Rust `FleetService` 一致：非回环地址按归一化 URL 合并，回环地址
// （`localhost`、`127.x.x.x`、`::1`）只属于所在设备，按 `nodeId::url` 各算一个。

import type { ParsedGatewayUrl } from "../lib/gatewayUrl";
import { groupKeyOf, normalizeGatewayUrl, parseGatewayUrl } from "../lib/gatewayUrl";
import type { FleetMagpieGateway, MagpieQuotaData, ManagedNode, NodeSnapshot } from "../lib/types";

export interface MagpieGatewayGroup {
  /** 去重键：与 `FleetMagpieGateway.key` 同口径。 */
  key: string;
  /** 归一化后的网关地址。 */
  gateway: string;
  gatewayName: string | null;
  loopback: boolean;
  /** 配置里指向该网关的设备，按纳管顺序。 */
  nodes: ManagedNode[];
  /** 实际取到数的那台设备：组内一定有设备，因此非空。 */
  queriedNode: ManagedNode;
  data: MagpieQuotaData;
  error: boolean;
}

export interface MagpieGatewayGroups {
  groups: MagpieGatewayGroup[];
  /** 有快照但没有 Magpie 读数的设备数。 */
  notConnectedCount: number;
}

/** 组头文案：有网关名时「名字 · 地址」，否则只显示地址。 */
export function gatewayLabel(group: Pick<MagpieGatewayGroup, "gateway" | "gatewayName">): string {
  return group.gatewayName === null ? group.gateway : `${group.gatewayName} · ${group.gateway}`;
}

/** 一台设备上报的全部网关；旧数据只有单个 `magpie` 字段时退回它。 */
export function readingTime(data: MagpieQuotaData): number {
  return Math.max(0, ...data.quotas.filter(q => !q.error).map(q => Date.parse(q.read_at ?? "") || 0));
}

export function nodeGateways(quota: NodeSnapshot["quota"]["data"]): MagpieQuotaData[] {
  if (quota === null) return [];
  if (quota.magpie_gateways !== undefined && quota.magpie_gateways.length > 0) return quota.magpie_gateways;
  return quota.magpie === null ? [] : [quota.magpie];
}

/**
 * 把一台设备最新上报的网关并入唯一网关列表：同键就地更新（组顺序不变），
 * 这台设备不再上报的网关只摘掉它的归属，没有设备可归的条目整条丢弃。
 */
export function reconcileGateways(
  previous: readonly FleetMagpieGateway[],
  snapshot: NodeSnapshot,
): FleetMagpieGateway[] {
  // 额度查询整体失败不代表网关被撤掉：保留上一次的归属与读数。
  if (snapshot.quota.data === null) return [...previous];
  const nodeId = snapshot.node.id;
  const gateways = nodeGateways(snapshot.quota.data);
  const reported = new Map<string, { parsed: ParsedGatewayUrl; data: MagpieQuotaData }>();
  for (const data of gateways) {
    const parsed = parseGatewayUrl(data.gateway);
    if (parsed !== null) reported.set(groupKeyOf(parsed, nodeId), { parsed, data });
  }
  // 配置损坏等报错返回空 URL + error 时，保留该设备原有的健康网关归属与读数。
  if (reported.size === 0 && gateways.some((entry) => entry.error !== null)) {
    return [...previous];
  }
  const next: FleetMagpieGateway[] = previous.flatMap((entry) => {
    const fresh = reported.get(entry.key);
    if (fresh === undefined) {
      if (!entry.node_ids.includes(nodeId)) return [entry];
      const nodeIds = entry.node_ids.filter((id) => id !== nodeId);
      return nodeIds.length === 0 ? [] : [{ ...entry, node_ids: nodeIds,
        queried_node_id: entry.queried_node_id === nodeId ? null : entry.queried_node_id }];
    }
    reported.delete(entry.key);
    const nodeIds = entry.node_ids.includes(nodeId) ? entry.node_ids : [...entry.node_ids, nodeId];
    const gatewayName = fresh.data.gateway_name ?? entry.gateway_name ?? null;
    // 共享网关已经有健康读数时，单台设备的失败结果不能把组头变成报错。
    const keepReading = entry.data.error === null && ((fresh.data.error !== null && nodeIds.length > 1)
      || readingTime(entry.data) > readingTime(fresh.data));
    return [keepReading
      ? { ...entry, node_ids: nodeIds, gateway_name: gatewayName }
      : { ...entry, node_ids: nodeIds, gateway_name: gatewayName, data: fresh.data, queried_node_id: nodeId }];
  });
  for (const [key, { parsed, data }] of reported) {
    next.push({ key, gateway: parsed.url, gateway_name: data.gateway_name ?? null,
      loopback: parsed.loopback, node_ids: [nodeId], queried_node_id: nodeId, data });
  }
  return next;
}

/** 摘掉某台设备的网关归属：设备被删除或换了连接方式时，旧读数不能再算在它头上。 */
export function withoutNodeGateways(
  previous: readonly FleetMagpieGateway[], nodeId: string,
): FleetMagpieGateway[] {
  return previous.flatMap((entry) => {
    if (!entry.node_ids.includes(nodeId)) return [entry];
    const nodeIds = entry.node_ids.filter((id) => id !== nodeId);
    return nodeIds.length === 0 ? [] : [{ ...entry, node_ids: nodeIds,
      queried_node_id: entry.queried_node_id === nodeId ? null : entry.queried_node_id }];
  });
}

interface Draft {
  key: string;
  gateway: string;
  gatewayName: string | null;
  loopback: boolean;
  nodeIds: string[];
  queriedNodeId: string | null;
  data: MagpieQuotaData;
  /** 当前 `data` 取自哪台设备；`null` 表示只有全量刷新的结果。 */
  dataNodeId: string | null;
}

export function magpieGatewayGroups({ nodes, snapshots, fleetMagpieGateways }: {
  nodes: readonly ManagedNode[];
  snapshots: Record<string, NodeSnapshot>;
  fleetMagpieGateways: readonly FleetMagpieGateway[];
}): MagpieGatewayGroups {
  const drafts = new Map<string, Draft>();
  const merge = (draft: Draft, nodeId: string, data: MagpieQuotaData, name: string | null): void => {
    if (!draft.nodeIds.includes(nodeId)) draft.nodeIds.push(nodeId);
    if (draft.gatewayName === null && name !== null) draft.gatewayName = name;
    // 健康读数压过报错；报错只替换同一来源的旧报错，免得把「有额度」的组头变成「连不上」。
    const fresher = data.error === null
      ? draft.data.error !== null || readingTime(data) > readingTime(draft.data)
        || (draft.dataNodeId === nodeId && readingTime(data) === readingTime(draft.data))
      : draft.dataNodeId === nodeId && draft.data.error !== null;
    if (fresher) {
      draft.data = data;
      draft.dataNodeId = nodeId;
      draft.queriedNodeId = nodeId;
    }
  };
  // 全量刷新已经按网关聚合过：先用它打底，组顺序因此与后端一致。
  for (const entry of fleetMagpieGateways) {
    drafts.set(entry.key, {
      key: entry.key, gateway: normalizeGatewayUrl(entry.gateway) ?? entry.gateway,
      gatewayName: entry.gateway_name ?? null, loopback: entry.loopback,
      nodeIds: [...entry.node_ids], queriedNodeId: entry.queried_node_id,
      data: entry.data, dataNodeId: entry.queried_node_id,
    });
  }

  for (const node of nodes) {
    const snapshot = snapshots[node.id];
    if (snapshot === undefined) continue;
    const names = new Map<string, string>();
    for (const ref of snapshot.status.data?.providers.magpie.gateways ?? []) {
      const parsed = parseGatewayUrl(ref.url);
      if (parsed !== null && ref.name !== undefined) names.set(parsed.url, ref.name);
    }
    for (const data of nodeGateways(snapshot.quota.data)) {
      const parsed = parseGatewayUrl(data.gateway);
      if (parsed === null) continue;
      const key = groupKeyOf(parsed, node.id);
      const name = data.gateway_name ?? names.get(parsed.url) ?? null;
      const draft = drafts.get(key);
      if (draft === undefined) {
        drafts.set(key, { key, gateway: parsed.url, gatewayName: name, loopback: parsed.loopback,
          nodeIds: [node.id], queriedNodeId: node.id, data, dataNodeId: node.id });
      } else {
        merge(draft, node.id, data, name);
      }
    }
  }

  const nodeById = new Map(nodes.map((node) => [node.id, node]));
  const groups: MagpieGatewayGroup[] = [];
  for (const draft of drafts.values()) {
    const members = draft.nodeIds.flatMap((id) => {
      const node = nodeById.get(id);
      return node === undefined ? [] : [node];
    });
    // 设备已被移除的旧网关条目不再占一块：没有设备可跳转的额度没法处理。
    if (members.length === 0) continue;
    const queried = draft.queriedNodeId === null ? undefined : nodeById.get(draft.queriedNodeId);
    groups.push({
      key: draft.key,
      gateway: draft.gateway,
      gatewayName: draft.gatewayName,
      loopback: draft.loopback,
      nodes: members,
      queriedNode: queried ?? members[0]!,
      data: draft.data,
      error: draft.data.error !== null,
    });
  }
  // 只有真的进了某个网关组的设备才算「接入」：共享网关被跳过的备机不算未接入，
  // 返回空地址的未配置设备与只有旧读数的设备才算。
  const connected = new Set(groups.flatMap((group) => group.nodes.map((node) => node.id)));
  const notConnectedCount = nodes.filter((node) =>
    snapshots[node.id] !== undefined && !connected.has(node.id)).length;
  return { groups, notConnectedCount };
}
