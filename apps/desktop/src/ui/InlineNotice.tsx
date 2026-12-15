import type { ReactNode } from "react";

export type InlineNoticeTone = "danger" | "warn" | "sunken" | "ok";

export type InlineNoticeProps = {
  tone: InlineNoticeTone;
  children: ReactNode;
  /** 默认 `status`；需要立即打断时用 `alert`。 */
  role?: "status" | "alert";
  /** 单行截断（横幅默认行为），末尾保留一个固定操作。 */
  truncate?: boolean;
  action?: ReactNode;
  className?: string;
};

/**
 * 单行提示条：背景与文字颜色来自 `layout.css` 的 `.banner--{tone}`，
 * 高度 36px，末尾固定一个操作按钮。
 */
export function InlineNotice({
  tone,
  children,
  role = "status",
  truncate = false,
  action,
  className,
}: InlineNoticeProps) {
  return (
    <div
      role={role}
      className={["banner", `banner--${tone}`, className].filter(Boolean).join(" ")}
    >
      <div
        className={truncate ? "banner-text" : undefined}
        style={truncate ? undefined : { flex: "1 1 auto", minWidth: 0 }}
      >
        {children}
      </div>
      {action ? <div className="banner-action">{action}</div> : null}
    </div>
  );
}
