import { formatClockTime, formatPercent } from "../lib/format";
import { magpieWindowPct } from "../lib/quotaView";
import type { MagpieGatewayGroup } from "./magpieGroup";
import { gatewayLabel } from "./magpieGroup";

export function findTightest(groups: readonly MagpieGatewayGroup[]) {
  const readings = groups.filter(group => !group.error).flatMap((group) => group.data.quotas.filter(q => !q.error).flatMap((quota) =>
    quota.windows.flatMap((window) => {
      const pct = magpieWindowPct(window);
      return pct === null ? [] : [{
        device: group.nodes.map((node) => node.name).join("、"),
        gateway: gatewayLabel(group),
        model: quota.name,
        window,
        pct,
      }];
    }),
  ));
  const primary = readings.filter(({ window }) => !window.aside);
  const candidates = primary.length > 0 ? primary : readings;
  return candidates.reduce<(typeof candidates)[number] | null>(
    (best, reading) => best === null || reading.pct < best.pct ? reading : best, null,
  );
}

export function TightestWindow({ groups }: { groups: readonly MagpieGatewayGroup[] }) {
  const tightest = findTightest(groups);
  if (tightest === null) return null;

  return (
    <aside className="tightest-window tabular-nums" aria-label="Magpie 额度摘要">
      <strong>剩余额度最少的{tightest.window.aside ? "窗口" : "主窗口"}</strong>
      <span>{tightest.gateway}{tightest.device ? `（${tightest.device}）` : ""} · {tightest.model} · {tightest.window.name}</span>
      <span>剩 {formatPercent(tightest.pct)} · {tightest.window.resets_at
        ? `${formatClockTime(tightest.window.resets_at)} 重置` : "重置时间未知"}</span>
    </aside>
  );
}
