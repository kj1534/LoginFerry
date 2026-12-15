import type { NodeSnapshot } from "../lib/types";
import { isAccountsList } from "../lib/types";
import type { LastOnlineSnapshot } from "./snapshotMerge";

// Keep failed slots only while they still belong to this device and account list.
export function mergeOnline(previous: LastOnlineSnapshot | undefined, current: NodeSnapshot, at: string): LastOnlineSnapshot {
  const old = previous?.snapshot.quota.data;
  const data = current.quota.data;
  if (!old || !data || !previous) return { snapshot: current, at };
  const list = current.accounts.data;
  const known = current.accounts.ok && list && isAccountsList(list) ? list.accounts : null;
  let retained = false;
  function merge<T extends { alias: string; scope?: string; error: unknown }>(
    provider: "codex" | "agy", entries: T[], prior: T[], failed: boolean,
  ) {
    const result = [...entries];
    for (const item of prior) {
      if (item.error || (known && !known.some(a => a.provider === provider && a.alias === item.alias
        && (provider === "agy" || (a.scope ?? "desktop") === item.scope)))) continue;
      const index = result.findIndex(a => a.alias === item.alias && a.scope === item.scope);
      if (index >= 0 && result[index]!.error) result[index] = item;
      else if (index < 0 && (failed || (!current.quota.ok && known !== null))) result.push(item);
      else continue;
      retained = true;
    }
    return result;
  }
  const codex = merge("codex", data.codex, old.codex, !!data.codex_error);
  const agy = merge("agy", data.agy, old.agy, !!data.agy_error);
  const snapshot = { ...current, quota: { ...current.quota, data: { ...data, codex, agy } },
    accounts: known ? current.accounts : previous.snapshot.accounts,
    status: current.status.ok ? current.status : previous.snapshot.status };
  return { snapshot, at: retained || !known || !current.status.ok ? previous.at : at };
}
