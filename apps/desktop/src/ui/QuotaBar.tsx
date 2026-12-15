export type QuotaBarSize = "sm" | "md";

export type QuotaBarProps = {
  /** 剩余百分比 0–100；`null` 表示未知（不画填充）。 */
  pct: number | null;
  /** 额度条的无障碍名称，含账号与窗口，例如「办公室 WSL · 5 小时窗口」。 */
  label: string;
  /** 设备离线回退快照：空心描边，不画填充。 */
  offline?: boolean;
  /** Magpie 次要窗口：更浅的中性填充。 */
  aside?: boolean;
  size?: QuotaBarSize;
  className?: string;
};

function toneClass(pct: number | null, aside: boolean): string | undefined {
  if (pct === null) return undefined;
  if (pct <= 0) return "quota-bar--danger";
  if (pct <= 15) return "quota-bar--warn";
  return aside ? "quota-bar--aside" : undefined;
}

/**
 * 额度条：4px 高（`md` 为 6px），`transform: scaleX()` 过渡不触发重排。
 * 默认色跟随主题， `≤15%` 转警示色、`≤0%` 转危险色。
 */
export function QuotaBar({
  pct,
  label,
  offline = false,
  aside = false,
  size = "sm",
  className,
}: QuotaBarProps) {
  const known = pct !== null && Number.isFinite(pct);
  const clamped = known ? Math.min(100, Math.max(0, pct)) : 0;
  const classes = [
    "quota-bar",
    toneClass(known ? clamped : null, aside),
    offline ? "quota-bar--offline" : undefined,
    className,
  ]
    .filter(Boolean)
    .join(" ");

  if (!known) return <span className="quota-bar quota-unknown" role="img" aria-label={label + "，额度未知"} />;
  return (
    <div
      className={classes}
      style={{ height: size === "md" ? 6 : 4 }}
      role="meter"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={known ? Math.round(clamped) : undefined}
      aria-valuetext={clamped === 0 ? "额度已耗尽" : known ? `${Math.round(clamped)}%` : "未知"}
    >
      <div
        className="quota-bar-fill"
        style={{ transform: `scaleX(${clamped / 100})` }}
      />
    </div>
  );
}
