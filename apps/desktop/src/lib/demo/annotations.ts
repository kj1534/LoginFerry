import type { MagpieAnnotation } from "../types";

export function parseAnnotations(text: string): { annotations: MagpieAnnotation[]; error: string | null } {
  const annotations: MagpieAnnotation[] = [];
  let current: { model?: string; multiplier?: string; promo_until?: string; note?: string } | null =
    null;
  const flush = (): void => {
    if (!current) {
      return;
    }
    if (!current.model || !current.multiplier) {
      throw new Error("每条 [[annotations]] 都需要 model 与 multiplier");
    }
    annotations.push({
      model: current.model,
      multiplier: current.multiplier,
      promo_until: current.promo_until ?? null,
      note: current.note ?? null,
      source: "annotated",
    });
    current = null;
  };
  try {
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (line === "" || line.startsWith("#")) {
        continue;
      }
      if (line === "[[annotations]]") {
        flush();
        current = {};
        continue;
      }
      const match = /^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"(.*)"$/.exec(line);
      if (!match) {
        throw new Error(`无法解析这一行：${line}`);
      }
      if (!current) {
        throw new Error("字段必须位于 [[annotations]] 段内");
      }
      const [, key, value] = match;
      if (key === "model" || key === "multiplier" || key === "promo_until" || key === "note") {
        current[key] = value!;
      }
    }
    flush();
  } catch (error) {
    return { annotations: [], error: error instanceof Error ? error.message : "标注文件格式无效" };
  }
  return { annotations, error: null };
}
