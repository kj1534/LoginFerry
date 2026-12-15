import type { AccountEntry, NodeSnapshot, AccountProvider, ManagedNode, SwitchScope } from "../lib/types";
import { accountEntries, currentAliasOf } from "../lib/view";
import { isGcpFallback } from "../lib/quotaView";
import { quotaQuery, type QuotaRequest } from "../state/quotaRequests";

export const groups = [
  { provider: "codex", scope: "desktop", title: "Codex 共用", current: "使用中" },
  { provider: "codex", scope: "headless-default", title: "Codex 隔离槽", current: "默认槽" },
  { provider: "agy", scope: null, title: "AGY", current: "使用中" },
] as const;
export type Group = (typeof groups)[number];
export type Filter = "all" | AccountProvider | "magpie";

export function aliasLabel(provider: AccountProvider, alias: string | null) {
  if (!alias) return "未设置";
  return provider === "agy" && alias === "active" ? "未保存的登录" : alias;
}

export function groupAccounts(snapshot: NodeSnapshot, group: Group) {
  const current = currentAliasOf(snapshot, group.provider, group.scope);
  const entries = accountEntries(snapshot.accounts.data).filter(row => row.provider === group.provider
    && (row.provider !== "agy" || row.alias !== "active" || current === "active")
    && (row.provider === "agy" || (row.scope === "headless") === (group.scope === "headless-default")));
  // 只置顶当前账号。其余行位置固定，查额完成或失败都不改变点击目标。
  return { current, entries: entries.sort((a, b) => Number(b.alias === current) - Number(a.alias === current)) };
}

export function switchTarget(node: ManagedNode, snapshot: NodeSnapshot, account: AccountEntry) {
  const { alias, provider } = account;
  const scope: SwitchScope | null = provider === "agy" ? null
    : account.scope === "headless" ? "headless-default" : "desktop";
  if (!node.enabled || snapshot.refreshError || snapshot.connectivity.state !== "ready" || !snapshot.accounts.ok ||
      currentAliasOf(snapshot, provider, scope) === alias || (provider === "agy" && alias === "active")) return null;
  return { node, provider, scope, alias };
}

export function isProject(snapshot: NodeSnapshot, row: AccountEntry) {
  if (row.provider !== "agy") return false;
  return isGcpFallback(row) || (!row.auth_method && isGcpFallback(snapshot.quota.data?.agy.find(q => q.alias === row.alias)));
}

export function matchesSearch(row: AccountEntry, text: string) {
  return [aliasLabel(row.provider, row.alias), row.email, row.project_id].some(value =>
    value?.toLowerCase().includes(text));
}

export function requestsFor(node: ManagedNode, snapshot: NodeSnapshot | undefined, filter: Filter, text: string): QuotaRequest[] {
  if (!snapshot || !node.enabled || snapshot.refreshError || snapshot.connectivity.state !== "ready") return [];
  if (filter === "magpie") return snapshot.status.data?.providers.magpie.configured ? [{ node, query: { provider: "magpie" } }] : [];
  if (!snapshot.accounts.ok || (snapshot.status.data && !snapshot.status.data.cli_version)) return [];
  return accountEntries(snapshot.accounts.data)
    .filter(row => row.provider !== "agy" || row.alias !== "active" || currentAliasOf(snapshot, "agy", null) === "active")
    .filter(row => (filter === "all" || row.provider === filter) && matchesSearch(row, text) && !isProject(snapshot, row))
    .map(row => ({ node, query: quotaQuery(row) }));
}
