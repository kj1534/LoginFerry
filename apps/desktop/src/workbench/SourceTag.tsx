// 额度来源标签与行内一次性提示：正常（实时）来源不标注，只有退回最近会话缓存时才写出来。

import type { CSSProperties } from "react";
import { useCallback, useEffect, useState } from "react";

import { formatClockTime, isStaleTimestamp } from "../lib/format";
import type { CodexQuotaSource } from "../lib/types";

export interface SourceTagProps {
  source: CodexQuotaSource;
  /** 该条额度的观测时间；缺失时按「不知道多久以前」处理，不判为过期。 */
  snapshotAt: string | null;
}

/**
 * `live_rpc` 是正常态，省略不标；`rollout_cache` 写「来自最近会话记录 · HH:mm」，
 * 超过 1 天转 `--warn` 并补「超过 1 天」。
 */
export function SourceTag({ source, snapshotAt }: SourceTagProps) {
  if (source !== "rollout_cache") {
    return null;
  }
  const stale = isStaleTimestamp(snapshotAt);
  const style: CSSProperties = {
    fontSize: "var(--fs-meta)",
    lineHeight: "var(--lh-meta)",
    fontVariantNumeric: "tabular-nums",
  };
  if (!stale) {
    style.color = "var(--ink-tertiary)";
  }
  return (
    <span className={stale ? "tag tag--warn" : undefined} style={style}>
      来自最近会话记录 · {formatClockTime(snapshotAt)}
      {stale ? " · 超过 1 天" : ""}
    </span>
  );
}

export type RowNote = { text: string; tone: "ok" | "warn" };

/** 行内操作反馈：显示几秒后自行消失，不残留上一次验证的结论。 */
export function useTransientNote(
  delay = 5000,
): [RowNote | null, (text: string, tone: RowNote["tone"]) => void] {
  const [note, setNote] = useState<RowNote | null>(null);
  const show = useCallback((text: string, tone: RowNote["tone"]) => {
    setNote({ text, tone });
  }, []);
  useEffect(() => {
    if (note === null) {
      return;
    }
    const timer = window.setTimeout(() => setNote(null), delay);
    return () => window.clearTimeout(timer);
  }, [note, delay]);
  return [note, show];
}
