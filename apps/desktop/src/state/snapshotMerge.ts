// 快照状态模型与纯合并函数：不依赖 React、不发起调用，便于单测与在刷新路径复用。
//
// 合并规则：`listNodes()` 是权威名单（含禁用设备），`fleet_refresh` 只提供观测值；
// 连接方式或 acct 路径变了，旧快照与离线回退记录一起作废。

import { isAccountsList, type AccountEntry, type FleetMagpieGateway, type FleetSnapshot, type ManagedNode, type NodeSnapshot } from "../lib/types";
import { reconcileGateways, withoutNodeGateways } from "../overview/magpieGroup";
import type { QuotaBatch, QuotaRead } from "./quotaRequests";
import { mergeOnline } from "./offlineCache";
import { collectIssueKeys } from "./issueKeys";

/** 离线回退展示用：最近一次成功在线时的快照与观测时间。 */
export interface LastOnlineSnapshot {
  snapshot: NodeSnapshot;
  at: string;
}

/** 后台完成提示里的逐项结果：预热、恢复这类批量操作各一行。 */
export interface BackgroundNoticeItem {
  label: string;
  ok: boolean;
  detail: string;
}

/** 后台完成提示：运维栏与操作记录共用一份，避免各自弹一套。 */
export interface BackgroundNotice {
  id: number;
  tone: "ok" | "danger" | "warn";
  text: string;
  items?: BackgroundNoticeItem[];
}

export interface SnapshotState {
  readingNodes?: Record<string, number>;
  quotaReads?: Record<string, QuotaRead>;
  quotaBatch?: QuotaBatch | null;
  runningDoctors?: Record<string, boolean>;
  nodes: ManagedNode[];
  snapshots: Record<string, NodeSnapshot>;
  lastOnlineSnapshots: Record<string, LastOnlineSnapshot>;
  /** 最近一次全量刷新得到的唯一网关额度；供总览按网关去重展示。 */
  fleetMagpieGateways: FleetMagpieGateway[];
  configRevision: Record<string, number>;
  nodeErrors: Record<string, string>;
  fleetError: string | null;
  updatedAt: Record<string, string>;
  epochs: Record<string, number>;
  /** 每个异常键已经出现过几次：同名异常复发时序号加 1（`#2`、`#3`）。 */
  issueEpochs: Record<string, number>;
  /** 上一次统计时仍存在的异常键：用来分辨「新出现」与「一直存在」。 */
  activeIssueKeys: string[];
  loading: boolean;
  refreshing: boolean;
  lastUpdatedAt: string | null;
  /** 后台写操作（预热、恢复、账号增删）完成后加 1，操作记录据此重读。 */
  operationsVersion: number;
  backgroundNotice: BackgroundNotice | null;
}

export interface SnapshotFetchers {
  fetchNodes: () => Promise<ManagedNode[]>;
  fetchAll: () => Promise<FleetSnapshot>;
  fetchNode: (nodeId: string) => Promise<NodeSnapshot>;
  fetchNodeState?: (nodeId: string) => Promise<NodeSnapshot>;
}

export const now = (): string => new Date().toISOString();

/** 只有连接方式与 acct 路径决定旧快照还能不能用；改名不影响数据归属。 */
export const connectionKey = (node: ManagedNode): string =>
  JSON.stringify([targetKey(node.target), node.acct_bin ?? null, node.os_hint ?? null]);

export function targetKey(target: ManagedNode["target"]): string {
  if (target.kind === "local") return "local";
  return JSON.stringify([target.kind, target.user ?? "", target.kind === "ssh" ? target.host : target.distribution]);
}

export const nodeKey = (node: ManagedNode) =>
  JSON.stringify([node.id, connectionKey(node), node.name, node.enabled, node.group, node.os_hint]);

export function errorText(error: unknown): string {
  if (typeof error === "string") return error.trim();
  return error instanceof Error ? error.message.trim() : "";
}

export type ChangedSlot = Pick<AccountEntry, "provider" | "scope" | "alias">;

// 只沿用同一连接、同一账号的额度。登录覆盖同名凭据时即使邮箱没变也淘汰旧值。
function keepQuota(source: NodeSnapshot, current: NodeSnapshot, changed?: ChangedSlot) {
  const old = source.quota.data;
  if (!old) return source.quota;
  const currentList = current.accounts.data;
  const priorList = source.accounts.data;
  const known = current.accounts.ok && currentList && isAccountsList(currentList) ? currentList.accounts : null;
  const prior = priorList && isAccountsList(priorList) ? priorList.accounts : [];
  const keep = (provider: AccountEntry["provider"], alias: string, scope: AccountEntry["scope"]) => {
    const match = (a: ChangedSlot) => a.provider === provider && a.alias === alias
      && (provider === "agy" || (a.scope ?? "desktop") === scope);
    if (changed && match(changed)) return false;
    if (!known) return true;
    const latest = known.find(match), original = prior.find(match);
    if (!latest) return false;
    return !original || (["email", "codex_home", "project_id", "location", "auth_method"] as const)
      .every(key => (original[key] ?? null) === (latest[key] ?? null));
  };
  return { ...source.quota, data: { ...old,
    codex: old.codex.filter(entry => keep("codex", entry.alias, entry.scope)),
    agy: old.agy.filter(entry => keep("agy", entry.alias, null)),
  } };
}

/** 状态刷新不覆盖额度时间、不让失效槽位经离线回退重新出现。 */
export function recordNodeState(base: SnapshotState, current: NodeSnapshot, changed?: ChangedSlot) {
  const id = current.node.id;
  const previous = base.snapshots[id];
  const cached = base.lastOnlineSnapshots[id];
  const usable = current.connectivity.state === "ready" && previous?.quota.data
    && connectionKey(previous.node) === connectionKey(current.node);
  if (previous && current.connectivity.state === "ready" && current.doctor.ok && !current.doctor.data && previous.doctor.data) {
    current = { ...current, doctor: previous.doctor };
  }
  const reading: NodeSnapshot = usable ? { ...current, quota: keepQuota(previous, current, changed),
    retainedQuotaAt: previous.retainedQuotaAt ?? base.updatedAt[id] ?? null,
  } : { ...current, retainedQuotaAt: null };
  const next = recordSnapshot(base, reading);
  if (!cached || connectionKey(cached.snapshot.node) !== connectionKey(current.node)) return next;
  const snapshot = { ...cached.snapshot, quota: keepQuota(cached.snapshot, current, changed),
    accounts: current.accounts.ok ? current.accounts : cached.snapshot.accounts,
    status: current.status.ok ? current.status : cached.snapshot.status };
  return { ...next, lastOnlineSnapshots: { ...base.lastOnlineSnapshots, [id]: { snapshot, at: cached.at } } };
}

/** 写入一份新快照：epoch 加 1；在线且额度可用时同时刷新离线回退用的记录。 */
export function recordSnapshot(base: SnapshotState, snapshot: NodeSnapshot): SnapshotState {
  const nodeId = snapshot.node.id;
  // 在线但额度没读到（超时、报错）不能顶掉上一次可用的读数，否则回退展示会变成空白。
  const usable = snapshot.retainedQuotaAt === undefined && snapshot.connectivity.state === "ready" && hasUsableQuotaReadings(snapshot);
  const at = now();
  const nodeErrors = { ...base.nodeErrors };
  delete nodeErrors[nodeId];
  const lastOnlineSnapshots = usable
    ? { ...base.lastOnlineSnapshots, [nodeId]: mergeOnline(base.lastOnlineSnapshots[nodeId], snapshot, at) }
    : base.lastOnlineSnapshots;
  return {
    ...base,
    snapshots: { ...base.snapshots, [nodeId]: snapshot },
    lastOnlineSnapshots,
    // 单设备刷新也要让唯一网关列表跟上这台设备的最新读数。
    fleetMagpieGateways: snapshot.retainedQuotaAt === undefined
      ? reconcileGateways(base.fleetMagpieGateways, snapshot) : base.fleetMagpieGateways,
    epochs: { ...base.epochs, [nodeId]: (base.epochs[nodeId] ?? 0) + 1 },
    nodeErrors, updatedAt: { ...base.updatedAt, [nodeId]: at },
  };
}

/**
 * 全量刷新后的唯一网关列表：服务端的按网关聚合是权威结果，但比它晚发起或晚收口的单设备变动
 * （设备改了连接、被删除，或单设备刷新先完成）不能被慢一步的全量响应盖回去。
 */
export function fleetGatewaysOf(
  baseline: readonly FleetMagpieGateway[],
  snapshots: Record<string, NodeSnapshot>,
  roster: readonly ManagedNode[],
  isNewer: (nodeId: string) => boolean,
): FleetMagpieGateway[] {
  const activeIds = new Set(roster.map((node) => node.id));
  let gateways = baseline.flatMap((entry) => {
    const nodeIds = entry.node_ids.filter((id) => activeIds.has(id));
    if (nodeIds.length === 0) return [];
    const queried = entry.queried_node_id !== null && activeIds.has(entry.queried_node_id)
      ? entry.queried_node_id
      : null;
    return [{ ...entry, node_ids: nodeIds, queried_node_id: queried }];
  });
  for (const node of roster) {
    if (!isNewer(node.id)) continue;
    const snapshot = snapshots[node.id];
    gateways = snapshot === undefined
      ? withoutNodeGateways(gateways, node.id)
      : reconcileGateways(gateways, snapshot);
  }
  return gateways;
}

/** 这份快照里有没有可用的额度读数：至少有一个未报错条目，或整体成功且尚未配置任何账号。 */
export function hasUsableQuotaReadings(snapshot: NodeSnapshot): boolean {
  const data = snapshot.quota.data;
  if (data === null) return false;
  const hasUsable =
    data.codex.some((entry) => entry.error === null) ||
    data.agy.some((entry) => entry.error === null) ||
    (data.magpie !== null && data.magpie.error === null) ||
    data.magpie_gateways?.some((entry) => entry.error === null);
  if (hasUsable) return true;
  const hasAny = data.codex.length > 0 || data.agy.length > 0 || data.magpie !== null;
  return snapshot.quota.ok && !hasAny && !data.codex_error && !data.agy_error && !data.magpie_gateways?.length;
}

/**
 * 按当前快照推进异常键的序号：新出现的键加 1，消失的键移出名单。
 *
 * 同一个异常消失后再复发会重新计一次，因此界面能把「第一次」和「第二次」区分开。
 */
export function trackIssueEpochs(
  base: SnapshotState,
  snapshots: Record<string, NodeSnapshot>,
  nodes: ManagedNode[],
): SnapshotState {
  const keys = collectIssueKeys(snapshots, nodes);
  const previous = new Set(base.activeIssueKeys);
  const issueEpochs = { ...base.issueEpochs };
  for (const key of keys) {
    if (!previous.has(key)) issueEpochs[key] = (issueEpochs[key] ?? 0) + 1;
  }
  return { ...base, issueEpochs, activeIssueKeys: keys };
}
export type RefreshResult =
  | { kind: "updated"; snapshot: NodeSnapshot }
  | { kind: "failed"; error: string }
  | { kind: "superseded" };
export type RefreshNode = (nodeId: string) => Promise<RefreshResult>;
