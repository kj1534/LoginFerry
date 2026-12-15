export function menuPosition(anchor: Pick<DOMRect, "left" | "right" | "top" | "bottom">,
  width: number, height: number, viewportWidth: number, viewportHeight: number, align: "start" | "end") {
  const margin = 8, gap = 4;
  const below = viewportHeight - anchor.bottom - margin - gap;
  const above = anchor.top - margin - gap;
  const flip = below < height && above > below;
  const maxHeight = Math.max(0, flip ? above : below);
  const top = flip ? anchor.top - gap - Math.min(height, maxHeight) : anchor.bottom + gap;
  const preferred = align === "end" ? anchor.right - width : anchor.left;
  return { left: Math.max(margin, Math.min(preferred, viewportWidth - width - margin)), top, maxHeight };
}
