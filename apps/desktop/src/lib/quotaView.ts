// 额度派生：窗口剩余百分比与主/次要窗口拆分，Codex / AGY / Magpie 共用同一套口径。
// 独立成模块，让 `view.ts` 与切换候选逻辑都能引用而不产生循环依赖。

import type { AgyQuotaBuckets, AgyQuotaEntry, QuotaData, MagpieWindow, QuotaWindow } from "./types";

function clampPct(value: number): number {
  return Math.min(Math.max(value, 0), 100);
}

/** Codex / AGY 窗口的剩余百分比；窗口缺失时为 `null`。 */
export function windowPct(window: QuotaWindow | null | undefined): number | null {
  if (!window || !Number.isFinite(window.remaining_pct)) {
    return null;
  }
  return clampPct(window.remaining_pct);
}

/** Magpie 窗口按 `remaining / limit` 折算剩余比例；缺少任一数值时为 `null`。 */
export function magpieWindowPct(window: MagpieWindow): number | null {
  const { remaining, limit } = window;
  if (remaining === null || limit === null) return null;
  if (!Number.isFinite(remaining) || !Number.isFinite(limit)) return null;
  return limit <= 0 ? null : clampPct((remaining / limit) * 100);
}

/* ------------------------- AGY GCP 项目计费兜底 ------------------------- */

/** AGY 账号走 GCP 项目计费（business 或 gcp 认证）：没有消费级额度窗口。 */
export function isGcpFallback(item: { auth_method?: string | null; billing_note?: string | null } | null | undefined): boolean {
  const method = item?.auth_method?.trim().toLowerCase();
  return method === "business" || method === "gcp" || /^GCP project billing\b/i.test(item?.billing_note ?? "");
}

/**
 * 健康的 GCP 兜底额度条目：认证方式为 business 或 gcp，且这次读取没有报错。
 * 带额度或鉴权错误的条目不能当兜底推荐，否则界面会把一次读取失败说成「有备选」。
 */
export function isGcpFallbackEntry(entry: AgyQuotaEntry | null | undefined): boolean {
  return entry != null && entry.error === null && isGcpFallback(entry);
}

/** 四个额度桶里是否至少观测到一个：全空时不该画 4 条空额度条。 */
export function hasAgyBuckets(buckets: AgyQuotaBuckets | null | undefined): boolean {
  if (!buckets) return false;
  return (
    buckets.gemini_5h !== null ||
    buckets.gemini_weekly !== null ||
    buckets.third_party_5h !== null ||
    buckets.third_party_weekly !== null
  );
}

/** GCP 兜底账号的标签：带项目号，便于区分同一台设备上的多个项目。 */
export function gcpFallbackTag(item: { project_id?: string | null } | null | undefined): string {
  const project = item?.project_id?.trim() ?? "";
  return project === "" ? "GCP 项目计费（兜底）" : `GCP 兜底（${project}）`;
}

/**
 * GCP 兜底账号的附加信息：机房位置与套餐层级，缺省时返回空串。
 * `billing_note` 是后端写入的英文标记，界面统一用中文兜底文案，不原样回显。
 */
export function gcpFallbackMeta(
  item: {
    location?: string | null;
    user_tier?: string | null;
    billing_note?: string | null;
  } | null | undefined,
): string {
  return [item?.location, item?.user_tier]
    .map((part) => part?.trim() ?? "")
    .filter((part) => part !== "")
    .join(" · ");
}

/** 把 Magpie 窗口拆成主窗口与 `aside` 次要窗口。 */
export function splitMagpieWindows(windows: readonly MagpieWindow[]): {
  primary: MagpieWindow[];
  aside: MagpieWindow[];
} {
  const primary: MagpieWindow[] = [];
  const aside: MagpieWindow[] = [];
  for (const window of windows) {
    (window.aside ? aside : primary).push(window);
  }
  return { primary, aside };
}


/** 其他账号失败时，仍展示这次读到的账号。 */
export function agyReading(quota: QuotaData | null, alias: string | null) {
  const entry = quota?.agy.find(item => item.alias === alias && !item.error);
  return entry && hasAgyBuckets(entry.buckets) ? entry : null;
}
