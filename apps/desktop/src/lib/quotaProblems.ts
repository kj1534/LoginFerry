import type { AccountProvider, ErrorInfo, NodeSnapshot } from "./types";
import { isGcpFallback } from "./quotaView";

export const RATE_LIMITED = "请求过于频繁，稍后再试";
export const UPDATE_ACCT = "请更新此设备的 acct";

/** 错误中可能带有连接地址和原始响应。只展示可直接采取的处理方式。 */
export function quotaFailure(message: string) {
  if (/不支持直接查额|不支持.*--direct|unexpected argument ['"]?--direct|UNSUPPORTED_DIRECT/i.test(message)) return UPDATE_ACCT;
  if (/\b429\b|HTTP_?429|rate[_ -]?limit|too many requests|请求过于频繁/i.test(message)) return RATE_LIMITED;
  if (/timed?[_ ]?out|timeout|超时/i.test(message)) return "查询超时，请重试";
  if (/\b403\b|HTTP_?403|forbidden|访问被拒绝/i.test(message)) return "无权读取额度，请检查账号权限";
  if (/\b401\b|HTTP_?401|重登|登录|授权|unauthori[sz]ed|token[_ ]?expired|auth[_ ]?expired|credential[_ ]?(invalid|missing)/i.test(message)) return "需重新登录";
  if (/network|connection|dns|网络|连接失败/i.test(message)) return "网络连接失败，请检查网络后重试";
  return null;
}

export function quotaAction(error: ErrorInfo) {
  switch (error.code) {
    case "CREDENTIAL_INVALID":
    case "CREDENTIAL_MISSING":
    case "AUTH_REQUIRED": return "需重新登录";
    case "QUOTA_FORBIDDEN": return "无权读取额度，请检查账号权限";
    case "QUOTA_RATE_LIMITED": return RATE_LIMITED;
    case "QUOTA_NETWORK": return "网络连接失败，请检查网络后重试";
    case "QUOTA_RESPONSE": return "服务未返回可用额度，请稍后重试";
    case "PREFLIGHT_BLOCKED": return "请先检查此账号的登录状态";
    case "COMMAND_FAILED": return "查询未完成，请检查 AGY 状态";
    // 账号在查询前已删除或更名时，Codex、AGY 都会返回 INVALID_ARGS。
    case "INVALID_ARGS":
    case "ACCOUNT_NOT_FOUND": return "请刷新状态，核对账号";
    case "ACTION_REQUIRED":
    case "VERIFICATION_REQUIRED": return "请先验证账号";
    case "TIMEOUT":
    case "QUOTA_TIMEOUT": return "查询超时，请重试";
    default: {
      const status = (error.details as { http_status?: number } | null)?.http_status;
      return quotaFailure(error.code + " " + (status ?? "") + " " + error.message) ?? "读取失败，请重试额度";
    }
  }
}

/** 额度总请求允许部分成功。只有明确归属于该供应商的错误才显示在其区域。 */
export function providerProblem(snapshot: NodeSnapshot, provider: AccountProvider): string | null {
  if (snapshot.retainedQuotaAt === null) return null;
  const data = snapshot.quota.data;
  if (!data) return snapshot.quota.ok ? null : "额度读取失败";
  const issue = provider === "codex" ? data.codex_error : data.agy_error;
  const failures: string[] = [];
  if (issue) failures.push(issue.message || quotaAction(issue));
  for (const row of data[provider]) {
    if (!row.error || ("buckets" in row && isGcpFallback(row))) continue;
    const scope = "scope" in row ? (row.scope === "headless" ? "隔离槽 " : "共用 ") : "";
    failures.push(scope + (provider === "agy" && row.alias === "active" ? "当前登录" : row.alias) + " " + quotaAction(row.error));
  }
  return failures.length ? failures.join("，") : null;
}

export function quotaFailureSummary(snapshot: NodeSnapshot): string | null {
  const data = snapshot.quota.data;
  if (!data) return null;
  const problems: string[] = [];
  for (const provider of ["codex", "agy"] as const) {
    const problem = providerProblem(snapshot, provider);
    if (problem) problems.push((provider === "codex" ? "Codex " : "AGY ") + problem);
  }
  for (const gateway of data.magpie_gateways?.length ? data.magpie_gateways : data.magpie ? [data.magpie] : []) {
    const label = gateway.gateway_name || "Magpie";
    if (gateway.error) problems.push(label + " " + quotaAction(gateway.error));
    for (const item of gateway.quotas) {
      if (item.error) problems.push(label + " · " + item.name + " " + quotaAction(item.error));
    }
  }
  return problems.length ? problems.join("，") : null;
}
