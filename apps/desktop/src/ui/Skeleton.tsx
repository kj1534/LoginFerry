import type { CSSProperties } from "react";

const LINE_KEYS = ["line-1", "line-2", "line-3", "line-4", "line-5", "line-6", "line-7", "line-8"];

export type SkeletonLineProps = {
  /** `full` 占满宽度，`short` 占 40%，数字为百分比宽度。 */
  width?: "full" | "short" | number;
  className?: string;
};

/** 单条骨架行：高度对齐正文行高，静态占位不闪烁。 */
export function SkeletonLine({ width = "full", className }: SkeletonLineProps) {
  const classes = [
    "skeleton-line",
    width === "short" ? "skeleton-line--short" : "skeleton-line--full",
    className,
  ]
    .filter(Boolean)
    .join(" ");

  const style: CSSProperties | undefined =
    typeof width === "number" ? { width: `${Math.min(100, Math.max(0, width))}%` } : undefined;

  return <div className={classes} style={style} aria-hidden="true" />;
}

export type SkeletonGroupProps = {
  lines?: number;
  /** 无障碍播报文案，默认「正在加载」。 */
  label?: string;
  className?: string;
};

/** 骨架组：`role="status"` + `aria-busy`，最后一行自动收短。 */
export function SkeletonGroup({
  lines = 3,
  label = "正在加载",
  className,
}: SkeletonGroupProps) {
  const keys = LINE_KEYS.slice(0, Math.max(1, lines));
  return (
    <div role="status" aria-busy="true" aria-label={label} className={className}>
      {keys.map((key, index) => (
        <SkeletonLine key={key} width={index === keys.length - 1 ? "short" : "full"} />
      ))}
    </div>
  );
}
