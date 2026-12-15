import type { PendingLogin } from "./pendingLogin";

export const PENDING_LOGIN_STORAGE_KEY = "acct.pendingLogin.v1";
type PendingMap = Record<string, PendingLogin>;

export function storage(): Storage | null {
  try {
    return typeof sessionStorage === "undefined" ? null : sessionStorage;
  } catch {
    return null;
  }
}

export function pendingLoginKey({ nodeId, provider, scope, alias }: PendingLogin): string {
  return `${nodeId}:${provider}:${scope ?? "-"}:${alias ?? "-"}`;
}

function parseEntry(value: unknown): PendingLogin | null {
  if (value === null || typeof value !== "object") {
    return null;
  }
  const entry = value as Record<string, unknown>;
  const nodeId = entry["nodeId"];
  const provider = entry["provider"];
  const openedAt = entry["openedAt"];
  if (typeof nodeId !== "string" || typeof openedAt !== "string") {
    return null;
  }
  if (provider !== "codex" && provider !== "agy") {
    return null;
  }
  const scope = entry["scope"];
  const baseline = entry["baselineAliases"];
  return {
    nodeId,
    provider,
    scope: scope === "desktop" || scope === "headless" ? scope : null,
    openedAt,
    alias: typeof entry["alias"] === "string" ? entry["alias"] : null,
    command: typeof entry["command"] === "string" ? entry["command"] : null,
    trusted: entry.trusted === true,
    ...(typeof entry.caseInsensitive === "boolean" ? { caseInsensitive: entry.caseInsensitive } : {}),
    ...(typeof entry.connection === "string" ? { connection: entry.connection } : {}),
    baselineAliases: Array.isArray(baseline)
      ? baseline.filter((alias): alias is string => typeof alias === "string")
      : [],
  };
}

export function readStorage(): PendingMap {
  const store = storage();
  const map: PendingMap = {};
  if (store === null) {
    return map;
  }
  try {
    const raw = store.getItem(PENDING_LOGIN_STORAGE_KEY);
    if (raw === null) {
      return map;
    }
    const parsed: unknown = JSON.parse(raw);
    if (parsed === null || typeof parsed !== "object") {
      return map;
    }
    for (const value of Object.values(parsed)) {
      const entry = parseEntry(value);
      if (entry !== null) {
        map[pendingLoginKey(entry)] = entry;
      }
    }
  } catch {
    return {};
  }
  return map;
}

