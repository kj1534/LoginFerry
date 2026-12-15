import { isAccountsList } from "../lib/types";
import type { AccountRenameRequest, NodeSnapshot } from "../lib/types";

// CLI 已确认的重命名只改变这一槽的别名与隔离目录。共用与隔离允许有完全相同的别名。
export function renameSnapshot(source: NodeSnapshot, request: AccountRenameRequest): NodeSnapshot {
  const { old_alias, new_alias, provider } = request;
  const scope = provider === "codex" ? request.scope ?? "desktop" : null;
  const matches = (item: { alias: string; scope?: string | null }) =>
    item.alias === old_alias && (provider === "agy" || (item.scope ?? "desktop") === scope);
  const renamed = <T extends { alias: string; codex_home?: string | null }>(item: T): T => {
    if (!matches(item)) return item;
    const next = { ...item, alias: new_alias };
    const home = item.codex_home;
    if (scope === "headless" && home && (home.endsWith("/" + old_alias) || home.endsWith("\\" + old_alias))) {
      next.codex_home = home.slice(0, -old_alias.length) + new_alias;
    }
    return next;
  };
  const list = source.accounts.data;
  const accounts = list && isAccountsList(list) ? { ...source.accounts, data: {
    accounts: list.accounts.map(a => a.provider === provider ? renamed(a) : a),
  } } : source.accounts;
  const status = source.status.data;
  const providers = status && { ...status.providers };
  if (providers) {
    if (scope === "headless") {
      providers.codex = { ...providers.codex, headless_slots: providers.codex.headless_slots.map(a =>
        a.alias === old_alias ? renamed({ ...a, scope: "headless" }) : a) };
    } else if (providers[provider].active === old_alias) {
      if (provider === "agy") providers.agy = { ...providers.agy, active: new_alias };
      else providers.codex = { ...providers.codex, active: new_alias };
    }
  }
  const quota = source.quota.data;
  return { ...source, accounts,
    status: providers && status ? { ...source.status, data: { ...status, providers } } : source.status,
    quota: quota ? { ...source.quota, data: { ...quota,
      codex: provider === "codex" ? quota.codex.map(renamed) : quota.codex,
      agy: provider === "agy" ? quota.agy.map(renamed) : quota.agy,
    } } : source.quota };
}
