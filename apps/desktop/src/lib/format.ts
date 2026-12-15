// 展示层格式化：只做纯字符串变换，不读取任何状态，便于单测与在任意渲染路径复用。

import type { MagpieWindow, NodeTarget } from "./types";

const PLACEHOLDER = "—";

/** 时间戳解析：空白与非法值一律视为缺失，不抛异常。 */
function parseTimestamp(timestamp: string | null | undefined): Date | null {
  if (timestamp === null || timestamp === undefined || timestamp.trim() === "") {
    return null;
  }
  const date = new Date(timestamp);
  return Number.isNaN(date.getTime()) ? null : date;
}

const CLOCK_FORMAT = new Intl.DateTimeFormat("en-GB", {
  hour: "2-digit",
  minute: "2-digit",
  hourCycle: "h23",
});

const LOCAL_FORMAT = new Intl.DateTimeFormat("en-GB", {
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  hourCycle: "h23",
});

function formatParts(
  format: Intl.DateTimeFormat,
  date: Date,
): Record<string, string> {
  const parts: Record<string, string> = {};
  for (const part of format.formatToParts(date)) {
    if (part.type !== "literal") {
      parts[part.type] = part.value;
    }
  }
  return parts;
}

/** 本地时钟时间 `HH:mm`；时间戳缺失或非法时返回占位符。 */
export function formatClockTime(timestamp: string | null | undefined): string {
  const date = parseTimestamp(timestamp);
  if (date === null) {
    return PLACEHOLDER;
  }
  const parts = formatParts(CLOCK_FORMAT, date);
  return `${parts["hour"]}:${parts["minute"]}`;
}

/** 本地日期时间 `MM-dd HH:mm`；时间戳缺失或非法时返回占位符。 */
export function formatLocalTime(timestamp: string | null | undefined): string {
  const date = parseTimestamp(timestamp);
  if (date === null) {
    return PLACEHOLDER;
  }
  const parts = formatParts(LOCAL_FORMAT, date);
  return `${parts["month"]}-${parts["day"]} ${parts["hour"]}:${parts["minute"]}`;
}

/**
 * 快照是否已超过 `thresholdHours` 小时：超过后时间标签改用警示色并注明「超过 1 天」。
 * 缺失或非法时间戳不判为过期（没有证据就不造告警）。
 */
export function isStaleTimestamp(
  iso: string | null | undefined,
  now: Date = new Date(),
  thresholdHours = 24,
): boolean {
  const date = parseTimestamp(iso);
  if (date === null) {
    return false;
  }
  return now.getTime() - date.getTime() > thresholdHours * 3_600_000;
}

/** 把剩余额度百分比格式化为 0–100 的百分数，超界值按边界处理。 */
export function formatPercent(
  value: number | null | undefined,
  fractionDigits = 0,
): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return PLACEHOLDER;
  }
  const digits = Math.min(Math.max(Math.trunc(fractionDigits), 0), 2);
  const clamped = Math.min(Math.max(value, 0), 100);
  return `${clamped.toFixed(digits)}%`;
}

/** Chrome 配置目录名：取路径最后一段非空名字，`/` 与 `\` 都当分隔符。 */
export function chromeDirName(path: string): string {
  const segments = path.split(/[\\/]+/).filter((segment) => segment.trim() !== "");
  return segments.at(-1) ?? "";
}

/** Magpie 窗口读数：优先用后端给的 `display`，否则拼 `remaining / limit unit`。 */
export function formatMagpieWindowValue(window: MagpieWindow): string {
  const display = window.display.trim();
  if (display !== "") {
    return display;
  }
  const { remaining, limit, unit } = window;
  if (remaining === null || limit === null) {
    return PLACEHOLDER;
  }
  const suffix = unit.trim() === "" ? "" : ` ${unit.trim()}`;
  return `${remaining} / ${limit}${suffix}`;
}

/** 节点端点的可读标签，永不包含凭据。 */
export function formatNodeEndpoint(target: NodeTarget): string {
  switch (target.kind) {
    case "local":
      return "本机";
    case "ssh":
      return target.user ? `${target.user}@${target.host}` : target.host;
    case "wsl":
      return target.user
        ? `wsl://${target.user}@${target.distribution}`
        : `wsl://${target.distribution}`;
    default:
      return PLACEHOLDER;
  }
}
