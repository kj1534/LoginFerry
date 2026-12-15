// 切换候选：同作用域内排除当前账号后的备选账号，按剩余额度降序。
// 只做纯计算，`view.test.ts` 从调用方视角覆盖。

import type {
  AccountProvider, AgyQuotaEntry, CodexQuotaEntry, NodeSnapshot, QuotaData, SwitchScope,
} from "./types";
import { isAccountsList } from "./types";
import { hasAgyBuckets, isGcpFallbackEntry, windowPct } from "./quotaView";

/** 切号抽屉里的备选账号：已排除当前账号，按剩余额度降序。 */
export interface SwitchCandidate {
  alias: string;
  remainingPct: number | null;
  /** AGY 账号走 GCP 项目计费（兜底）：没有消费级窗口，排在有观测值的消费级账号之后。 */
  gcpFallback?: boolean;
}

const scopeOf = (scope: SwitchScope | null): "desktop" | "headless" =>
  scope === "headless-default" ? "headless" : "desktop";

/** 该作用域下真正可切换到的账号别名：优先读账号列表，列表缺失时退回额度条目。 */
function candidateAliases(
  snapshot: NodeSnapshot | undefined,
  provider: AccountProvider,
  scope: SwitchScope | null,
): string[] {
  if (snapshot === undefined) return [];
  const wanted = scopeOf(scope);
  const matches = (accountScope: string | null): boolean => provider === "agy" || (accountScope ?? "desktop") === wanted;
  const data = snapshot.accounts.data;
  const listed = data !== null && isAccountsList(data)
    ? data.accounts
        .filter((account) => account.provider === provider && matches(account.scope))
        .map((account) => account.alias)
    : [];
  if (listed.length > 0 || (snapshot.accounts.ok && data && isAccountsList(data))) return [...new Set(listed)];
  const quota = snapshot.quota.data;
  if (quota === null) return [];
  const fromQuota = provider === "agy"
    ? quota.agy.map((entry) => entry.alias)
    : quota.codex.filter((entry) => matches(entry.scope)).map((entry) => entry.alias);
  return [...new Set(fromQuota)];
}

/**
 * AGY 四个桶里已观测到的最小值：最紧的那一桶才代表整体余量。
 * 条目带着显式错误或鉴权诊断时，桶里的数字不可信，按「没有可用额度」处理。
 */
function agyFloor(entry: AgyQuotaEntry | undefined): number | null {
  if (entry === undefined || entry.error !== null) return null;
  const pcts = Object.values(entry.buckets)
    .map((window) => windowPct(window))
    .filter((pct): pct is number => pct !== null);
  return pcts.length === 0 ? null : Math.min(...pcts);
}

/** 单个备选账号的剩余额度：Codex 取 5 小时窗口，AGY 取四个桶的最小值。 */
function candidatePct(
  quota: QuotaData | null,
  provider: AccountProvider,
  alias: string,
  scope: SwitchScope | null,
): number | null {
  if (quota === null) return null;
  if (provider === "agy") {
    return agyFloor(quota.agy.find((entry) => entry.alias === alias));
  }
  const wanted = scopeOf(scope);
  const entry = quota.codex.find((item) => item.alias === alias && item.scope === wanted);
  if (entry === undefined || entry.error !== null || entry.ordinary_usage_allowed === false) return null;
  return windowPct(entry.windows["5h"] ?? null);
}

/** 排序档位：有观测值的消费级账号 → GCP 兜底 → 余量未知的消费级账号。 */
function candidateRank(candidate: SwitchCandidate): number {
  if (candidate.gcpFallback === true) return 1;
  return candidate.remainingPct !== null ? 0 : 2;
}

/** 纯 GCP 兜底账号：business 认证、没有消费级窗口、且这次额度读取没报错。 */
function isPureGcpFallback(quota: QuotaData | null, alias: string): boolean {
  const entry = quota?.agy.find((item) => item.alias === alias) ?? null;
  return isGcpFallbackEntry(entry) && !hasAgyBuckets(entry?.buckets);
}

/** 同作用域的备选账号，按剩余额度降序；没有观测值的排最后。 */
export function switchCandidates(
  snapshot: NodeSnapshot | undefined,
  provider: AccountProvider,
  scope: SwitchScope | null,
  currentAlias: string | null,
): SwitchCandidate[] {
  if (snapshot?.refreshError || snapshot?.connectivity.state !== "ready") return [];
  const quota = snapshot.quota.data;
  return candidateAliases(snapshot, provider, scope)
    .filter((alias) => alias !== currentAlias)
    .map((alias) => ({
      alias,
      remainingPct: candidatePct(quota, provider, alias, scope),
      ...(provider === "agy" && isPureGcpFallback(quota, alias) ? { gcpFallback: true } : {}),
    }))
    .sort((left, right) => {
      const rank = candidateRank(left) - candidateRank(right);
      return rank !== 0 ? rank : (right.remainingPct ?? -1) - (left.remainingPct ?? -1);
    });
}

/** 该设备该 Provider/Scope 下的可用账号数：少于 2 个就没有可切换的目标。 */
export function availableAccountCount(
  snapshot: NodeSnapshot | undefined,
  provider: AccountProvider,
  scope: SwitchScope | null,
): number {
  return candidateAliases(snapshot, provider, scope).length;
}

/**
 * Codex 窗口是否都还有余量：没报错、普通用量没被禁用，且每个已观测窗口都大于 0。
 * 窗口存在但剩余比例未知（`null`）、或一个窗口都没观测到时同样不算健康。
 */
function isHealthyCodexEntry(entry: CodexQuotaEntry): boolean {
  if (entry.error !== null || entry.ordinary_usage_allowed === false) return false;
  let observed = 0;
  for (const item of [entry.windows["5h"], entry.windows["7d"]]) {
    if (item === null || item === undefined) continue;
    const pct = windowPct(item);
    if (pct === null || pct <= 0) return false;
    observed += 1;
  }
  return observed > 0;
}

/**
 * 健康的 Codex 命令行槽位：只留额度确有余量的账号。
 * 恢复计划还没读到时，跨号重开只在这里挑账号，耗尽的、额度未知的和报错的槽位都不出命令。
 */
export function healthyHeadlessCodexAliases(snapshot: NodeSnapshot | undefined): string[] {
  const quota = snapshot?.quota.data ?? null;
  if (quota === null || snapshot?.refreshError || snapshot?.connectivity.state !== "ready") return [];
  const registered = new Set(candidateAliases(snapshot, "codex", "headless-default"));
  return [
    ...new Set(
      quota.codex
        .filter((entry) => entry.scope === "headless" && registered.has(entry.alias) && isHealthyCodexEntry(entry))
        .map((entry) => entry.alias),
    ),
  ];
}
