// Magpie 账本：顶部「最紧窗口」+ 按唯一网关分块的主窗口额度条、次要窗口胶囊与倍率标注。

import { formatClockTime, formatMagpieWindowValue } from "../lib/format";
import type { MagpieAnnotation, MagpieProviderQuota, ManagedNode, NodeSnapshot } from "../lib/types";
import { magpieWindowPct, splitMagpieWindows } from "../lib/quotaView";
import { useSnapshotStore } from "../state/snapshotStore";
import { QuotaBar } from "../ui";
import { LedgerGroupHeader } from "./LedgerGroupHeader";
import type { MagpieGatewayGroup } from "./magpieGroup";
import { gatewayLabel, magpieGatewayGroups } from "./magpieGroup";
import { TightestWindow } from "./TightestWindow";

export interface MagpieLedgerProps {
  nodes: ManagedNode[];
  snapshots: Record<string, NodeSnapshot>;
  onOpenDevice: (nodeId: string) => void;
}

const META = { fontSize: "var(--fs-meta)", lineHeight: "var(--lh-meta)", color: "var(--ink-tertiary)" } as const;
const BAR_ROW = { display: "flex", alignItems: "center", gap: "var(--sp-2)", minWidth: 0 } as const;
const PILL_ROW = { display: "flex", flexWrap: "wrap", gap: "var(--sp-1)" } as const;
const MAX_PILLS = 3;
/** 行内可交互元素自己不触发行跳转。 */
const INTERACTIVE = "a, button, input, select, textarea, label";

/** 只取与该模型相关的标注；模型名对不上就不硬凑。 */
export function matchingAnnotations(quota: MagpieProviderQuota, annotations: readonly MagpieAnnotation[]): MagpieAnnotation[] {
  const keys = new Set([quota.name, quota.provider].map(value => value.trim().toLowerCase()).filter(Boolean));
  return annotations.filter(a => keys.has(a.model.trim().toLowerCase()));
}

function gatewayAnnotations(group: MagpieGatewayGroup) {
  const known = new Set(group.data.models.map(m => m.toLowerCase()));
  return group.data.annotations.filter(a => known.has(a.model.toLowerCase()) &&
    !group.data.quotas.some(quota => matchingAnnotations(quota, [a]).length));
}

interface MagpieRowProps {
  group: MagpieGatewayGroup;
  quota: MagpieProviderQuota;
  onOpenDevice: (nodeId: string) => void;
}

function MagpieRow({ group, quota, onOpenDevice }: MagpieRowProps) {
  const { primary, aside } = splitMagpieWindows(quota.windows);
  const matched = matchingAnnotations(quota, group.data.annotations);
  const shown = matched.slice(0, MAX_PILLS);
  const hidden = matched.length - shown.length;
  const node = group.queriedNode;
  const open = () => onOpenDevice(node.id);

  return (
    <tr
      className="ledger-row"
      onClick={(event) => {
        if (!(event.target instanceof Element) || event.target.closest(INTERACTIVE) !== null) {
          return;
        }
        open();
      }}
    >
      <td className="col-device">
        <a
          className="row-link truncate"
          href={`#/device/${encodeURIComponent(node.id)}`}
          onClick={(event) => {
            event.preventDefault();
            open();
          }}
        >
          {quota.name || quota.provider}
        </a>
      </td>
      <td>
        {quota.error && <p className="quota-issue" role="status">额度读取失败，{quota.error.message}</p>}
        {!primary.length && !quota.error && "—"}
        {primary.map(main => <div key={main.name}>
        <div style={BAR_ROW}>
          {primary.length > 1 && <span>{main.name}</span>}
          <QuotaBar
            pct={main === null ? null : magpieWindowPct(main)}
            label={`${node.name} · ${main?.name ?? "主窗口"}`}
          />
          <span className="cell-num">{main === null ? "—" : formatMagpieWindowValue(main)}</span>
        </div>
        {main?.resets_at === null || main?.resets_at === undefined ? null : (
          <span className="tabular-nums" style={META}>
            {formatClockTime(main.resets_at)} 重置
          </span>
        )}
        </div>)}
      </td>
      <td>
        {aside.length === 0 ? (
          <span style={META}>—</span>
        ) : (
          <span style={PILL_ROW}>
            {aside.map((window) => (
              <span key={`${group.key}:${quota.name}:${window.name}`} className="tag">
                {window.name} <span className="tabular-nums">{formatMagpieWindowValue(window)}</span>
              </span>
            ))}
          </span>
        )}
      </td>
      <td className="col-actions">
        {shown.map((annotation) => (
          <span
            key={`${group.key}:${quota.name}:${annotation.model}:${annotation.multiplier}`}
            className="tag tag--code"
            title={
              annotation.promo_until === null
                ? annotation.model
                : `${annotation.model} · 优惠到 ${annotation.promo_until}`
            }
          >
            ×{annotation.multiplier.replace(/x$/i, "")}
          </span>
        ))}
        {hidden > 0 ? <span className="tag tag--code">+{hidden}</span> : null}
        {shown.length === 0 && hidden === 0 ? <span style={META}>—</span> : null}
      </td>
    </tr>
  );
}

export function MagpieLedger({ nodes, snapshots, onOpenDevice }: MagpieLedgerProps) {
  // 唯一网关由后端全量刷新聚合，逐设备快照只用来补名字与未接入计数。
  const { fleetMagpieGateways } = useSnapshotStore();
  const { groups, notConnectedCount } = magpieGatewayGroups({ nodes, snapshots, fleetMagpieGateways });

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-3)" }}>
      <TightestWindow groups={groups} />

      {groups.map((group) => (
        <section className="ledger-group" key={group.key}>
          <LedgerGroupHeader name={gatewayLabel(group)} detail={
            <span style={PILL_ROW}>
              {group.nodes.map((node) => <span key={node.id} className="tag">{node.name}</span>)}
              {group.error ? <span className="tag tag--warn">这次没读到</span> : null}
            </span>
          } />
          {gatewayAnnotations(group).map(a => <span key={a.model} className="tag">{a.model} ×{a.multiplier.replace(/x$/i, "")}</span>)}
          <table className="ledger-table magpie-ledger-table">
            <caption className="sr-only">{gatewayLabel(group)}的 Magpie 额度</caption>
            <thead>
              <tr>
                <th scope="col" className="col-device">提供方</th><th scope="col">主窗口</th>
                <th scope="col">次要窗口</th><th scope="col" className="col-actions">倍率</th>
              </tr>
            </thead>
            <tbody>
              {group.data.quotas.length === 0 ? (
                <tr className="ledger-row ledger-row--offline"><td colSpan={4}>没读到 Magpie 额度</td></tr>
              ) : group.data.quotas.map((quota) => (
                <MagpieRow key={`${group.key}:${quota.provider}:${quota.name}`}
                  group={group} quota={quota} onOpenDevice={onOpenDevice} />
              ))}
            </tbody>
          </table>
        </section>
      ))}

      {notConnectedCount === 0 ? null : (
        <p style={META}>另有 {notConnectedCount} 台设备未接入 Magpie</p>
      )}
    </div>
  );
}
