import { connectivityCopy } from "../lib/connectivity";
import type { DiscoveryRow } from "./DiscoveryTable";

export function hasSupportedHarness({ result }: DiscoveryRow): boolean {
  return !result || !result.ok || !!result.harnesses?.some(name => name === "codex" || name === "agy");
}

export function isImportable(row: DiscoveryRow): boolean {
  const { result } = row;
  return !!result?.ok && result.connectivity?.state === "ready" && result.acct_available && hasSupportedHarness(row);
}

export function needsAcct(row: DiscoveryRow): boolean {
  const { result } = row;
  return !!result?.ok && result.connectivity?.state === "missing_acct" && hasSupportedHarness(row);
}

export function statusOf(row: DiscoveryRow, managed: boolean) {
  const { result } = row;
  if (!result) return { text: "待检查", warn: false };
  if (needsAcct(row)) return { text: managed ? "缺少 acct" : "缺少 acct，设备尚未保存。", warn: true };
  if (result.connectivity && result.connectivity.state !== "ready") {
    return { text: connectivityCopy(result.connectivity.state).label, warn: true };
  }
  if (!hasSupportedHarness(row)) return { text: "未检测到 Codex 或 AGY", warn: true };
  if (!isImportable(row)) return { text: "检查未通过", warn: true };
  return { text: managed ? "已添加" : "可以添加", warn: false };
}
