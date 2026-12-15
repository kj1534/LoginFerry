export type StatusDotStatus = "online" | "warn" | "recovery" | "offline" | "missing";

export type StatusDotProps = {
  status: StatusDotStatus;
  /** 状态的人话名称，例如「在线」「需要恢复」。 */
  label: string;
  className?: string;
};

const COLORS: Record<StatusDotStatus, string> = {
  online: "var(--ok)",
  warn: "var(--warn)",
  recovery: "var(--danger)",
  offline: "var(--offline)",
  missing: "var(--warn)",
};

/**
 * 8px 状态图形：形状 + 颜色双编码，不依赖颜色单通道辨识。
 * 圆（在线）/ 菱形（体检异常）/ 三角（需要恢复）/ 空心环（离线）。
 */
export function StatusDot({ status, label, className }: StatusDotProps) {
  return (
    <svg
      className={className}
      role="img"
      aria-label={label}
      width={8}
      height={8}
      viewBox="0 0 8 8"
      focusable="false"
      style={{
        display: "inline-block",
        flex: "0 0 auto",
        verticalAlign: "middle",
        color: COLORS[status],
      }}
    >
      {status === "online" ? <circle cx={4} cy={4} r={4} fill="currentColor" /> : null}
      {status === "warn" ? (
        <polygon points="4,0.3 7.7,4 4,7.7 0.3,4" fill="currentColor" />
      ) : null}
      {status === "recovery" ? (
        <polygon points="4,0.5 7.5,7.4 0.5,7.4" fill="currentColor" />
      ) : null}
      {status === "missing" ? (
        <path d="M1 1h6v6H1z M1 7 7 1" fill="none" stroke="currentColor" />
      ) : null}
      {status === "offline" ? (
        <circle
          cx={4}
          cy={4}
          r={3}
          fill="none"
          stroke="currentColor"
          strokeWidth={1.5}
        />
      ) : null}
    </svg>
  );
}
