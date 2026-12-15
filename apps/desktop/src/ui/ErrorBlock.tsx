import type { ReactNode } from "react";
import { useEffect, useId, useState } from "react";
import { Check, Copy } from "lucide-react";
import { Button } from "./Button";

export type ErrorBlockProps = {
  /** 人话标题：发生了什么。 */
  title: string;
  /** 下一步可执行动作的说明。 */
  nextAction?: ReactNode;
  /** 动作按钮区。 */
  actions?: ReactNode;
  /** 原始 `error.code` / `exit_code` / `message`，默认折叠。 */
  detail?: string;
  className?: string;
};

/**
 * 统一报错块：人话标题 + 下一步 + 折叠的等宽「技术详情」（附复制按钮）。
 * 不使用 `error.code` 作为标题。
 */
export function ErrorBlock({
  title,
  nextAction,
  actions,
  detail,
  className,
}: ErrorBlockProps) {
  const [expanded, setExpanded] = useState(false);
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");
  const detailId = useId();

  useEffect(() => {
    if (copyState !== "copied") return;
    const timer = window.setTimeout(() => setCopyState("idle"), 2000);
    return () => window.clearTimeout(timer);
  }, [copyState]);

  const copyDetail = async () => {
    if (!detail) return;
    try {
      await navigator.clipboard.writeText(detail);
      setCopyState("copied");
    } catch {
      setCopyState("failed");
    }
  };

  const copyStatus =
    copyState === "copied"
      ? "已复制技术详情"
      : copyState === "failed"
        ? "复制失败，请手动选中复制"
        : "";

  return (
    <section
      className={["banner", "banner--danger", className].filter(Boolean).join(" ")}
      style={{ alignItems: "stretch", padding: "var(--sp-3)" }}
    >
      <div
        style={{
          display: "flex",
          flexDirection: "column",
          gap: "var(--sp-2)",
          flex: "1 1 auto",
          minWidth: 0,
        }}
      >
        <p style={{ fontWeight: 600 }}>{title}</p>
        {nextAction ? <div>{nextAction}</div> : null}
        {actions ? (
          <div style={{ display: "flex", flexWrap: "wrap", gap: "var(--sp-2)" }}>
            {actions}
          </div>
        ) : null}
        {detail ? (
          <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-2)" }}>
            <div style={{ display: "flex", gap: "var(--sp-2)" }}>
              <Button
                variant="ghost"
                size="sm"
                aria-expanded={expanded}
                aria-controls={expanded ? detailId : undefined}
                onClick={() => setExpanded((current) => !current)}
              >
                技术详情
              </Button>
              {expanded ? (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={copyDetail}
                  icon={
                    copyState === "copied" ? (
                      <Check size={14} aria-hidden="true" />
                    ) : (
                      <Copy size={14} aria-hidden="true" />
                    )
                  }
                >
                  {copyState === "copied" ? "已复制" : "复制详情"}
                </Button>
              ) : null}
              {/* 复制结果单独播报：按钮文字变化不足以让读屏用户知道复制成功与否 */}
              <span role="status" aria-live="polite" className="sr-only">
                {copyStatus}
              </span>
            </div>
            {expanded ? (
              <pre
                id={detailId}
                className="mono"
                style={{
                  margin: 0,
                  padding: "var(--sp-2)",
                  borderRadius: "var(--r-sm)",
                  background: "var(--surface-sunken)",
                  color: "var(--ink-secondary)",
                  fontSize: "var(--fs-meta)",
                  lineHeight: "var(--lh-meta)",
                  whiteSpace: "pre-wrap",
                  wordBreak: "break-all",
                  maxHeight: 200,
                  overflowY: "auto",
                  overscrollBehavior: "contain",
                }}
              >
                {detail}
              </pre>
            ) : null}
          </div>
        ) : null}
      </div>
    </section>
  );
}
