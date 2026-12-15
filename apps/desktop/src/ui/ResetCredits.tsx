import { formatLocalTime } from "../lib/format";
import type { CodexQuotaEntry } from "../lib/types";

/** 未返回时留空，明确为零时显示 0；明细可能只列出一部分。 */
export function ResetCredits({ entry }: { entry: CodexQuotaEntry | null }) {
  const cards = entry?.rate_limit_reset_credits;
  if (!cards || entry?.error || !Number.isSafeInteger(cards.available_count) || cards.available_count < 0) return null;
  const { available_count: count, credits } = cards;
  const label = "重置卡 " + count + " 张";
  if (count === 0) return <span className="reset-credits">{label}</span>;
  return (
    <details className="reset-credits">
      <summary>{label}</summary>
      {credits?.map(({ name, expires_at }, index) => (
        <div key={index}>
          {name || "重置卡"} · {expires_at && Number.isFinite(Date.parse(expires_at))
            ? formatLocalTime(expires_at) + " 到期" : "到期时间未知"}
        </div>
      ))}
      {(!credits || credits.length < count) && <div>{credits?.length ? "部分明细未返回" : "未返回明细"}</div>}
    </details>
  );
}
