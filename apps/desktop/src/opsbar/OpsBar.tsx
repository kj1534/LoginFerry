import type { RefreshNode } from "../state/snapshotMerge";
// 运维栏收起时仅显示连接与事务状态，按需展开体检和进程管理。

import { useId, useMemo, useState } from "react";

import { agyServiceName } from "../lib/connectivity";
import type { ManagedNode, NodeSnapshot } from "../lib/types";
import { collectIssueOccurrences, deriveOpsBarExpanded, pruneAckedKeys } from "../state/issueKeys";
import type { BackgroundNotice } from "../state/snapshotMerge";
import { useSnapshotStore } from "../state/snapshotStore";
import { usePersistedTab } from "../state/usePersistedTab";
import type { SegmentedOption } from "../ui";
import { Button, InlineNotice, SegmentedTabs } from "../ui";
import { IssuesPanel } from "./IssuesPanel";
import { ProcessPanel } from "./ProcessPanel";

export interface OpsBarProps {
  nodes: ManagedNode[];
  snapshots: Record<string, NodeSnapshot>;
  issueRequest: number;
  activeNodeId: string | null;
  /** 顶部横幅已经承载的原始异常键（不带出现序号）。 */
  suppressedKeys: ReadonlySet<string>;
  onRefreshNode: RefreshNode;
  /** 后台写操作的完成提示：出现在运维栏顶部，可关闭。 */
  backgroundNotice: BackgroundNotice | null;
  onClearBackgroundNotice: () => void;
  /**
   * 用户开合偏好；`null` 表示「按异常自动决定」。
   * 传了就是受控（总览横条与工作台横幅借此直接展开运维栏），不传则自己管。
   */
  userExpanded?: boolean | null;
  onUserExpandedChange?: (next: boolean | null) => void;
}

const TABS = ["issues", "processes"] as const;
type OpsTab = (typeof TABS)[number];

const TAB_KEY = "acct.opsBarTab.v1";
const TAB_OPTIONS: ReadonlyArray<SegmentedOption<OpsTab>> = [
  { value: "issues", label: "恢复与体检" },
  { value: "processes", label: "进程与服务" },
];
/** 后台提示里的逐项结果：一行一个账号，跟着提示条一起展开。 */
const NOTICE_ITEMS = {
  display: "flex", flexDirection: "column", gap: "2px",
  maxHeight: "18vh", overflowY: "auto", margin: "2px 0", padding: 0, listStyle: "none",
} as const;

export function OpsBar({
  issueRequest, nodes, snapshots, activeNodeId, suppressedKeys, onRefreshNode, backgroundNotice,
  onClearBackgroundNotice, userExpanded: controlledExpanded, onUserExpandedChange,
}: OpsBarProps) {
  const panelId = useId();
  const [handled, setHandled] = useState(issueRequest);
  const [preferredTab, setPreferredTab] = usePersistedTab<OpsTab>(TAB_KEY, TABS, "issues");
  const tab = handled === issueRequest ? preferredTab : "issues";
  const setTab = (value: OpsTab) => { setHandled(issueRequest); setPreferredTab(value); };
  const [ackedState, setAcked] = useState<ReadonlySet<string>>(() => new Set<string>());
  const [localExpanded, setLocalExpanded] = useState<boolean | null>(null);
  const controlled = controlledExpanded !== undefined;
  const userExpanded = controlled ? controlledExpanded : localExpanded;
  const setUserExpanded = (next: boolean | null) => {
    if (controlled) onUserExpandedChange?.(next);
    else setLocalExpanded(next);
  };

  const scoped = useMemo(
    () => (activeNodeId === null ? nodes : nodes.filter((node) => node.id === activeNodeId)),
    [activeNodeId, nodes],
  );
  const scopedSnapshots = useMemo(() => {
    const map: Record<string, NodeSnapshot> = {};
    for (const node of scoped) {
      const snapshot = snapshots[node.id];
      if (snapshot !== undefined) map[node.id] = snapshot;
    }
    return map;
  }, [scoped, snapshots]);

  // 异常键带出现序号（`key#2`）：同名异常消失后再复现时键就变了，旧确认记录
  // 不再命中，运维栏自己重新弹开，不需要任何 effect 或渲染期写状态。
  const issueEpochs = useSnapshotStore().issueEpochs;
  const keys = useMemo(
    () => collectIssueOccurrences(scopedSnapshots, scoped, issueEpochs),
    [scopedSnapshots, scoped, issueEpochs],
  );
  // 被顶部横幅承载的键也换算成同样的出现序号，否则复发时会被旧序号挡住。
  const suppressed = useMemo(() => {
    const next = new Set<string>();
    for (const key of suppressedKeys) next.add(`${key}#${issueEpochs[key] ?? 1}`);
    return next;
  }, [suppressedKeys, issueEpochs]);
  // 异常消失后确认记录一并作废，再次出现时能重新提醒。
  const acked = useMemo(() => pruneAckedKeys(ackedState, keys), [ackedState, keys]);
  const expanded = deriveOpsBarExpanded(keys, acked, suppressed, userExpanded);

  let totalPids = 0;
  let services = 0, running = 0;
  for (const { status, host, node } of Object.values(scopedSnapshots)) {
    const agyName = agyServiceName(host?.os ?? node.os_hint);
    for (const process of status.data?.processes ?? []) {
      if (process.name === "codex") totalPids += process.pids.length;
    }
    for (const service of status.data?.services ?? []) {
      if (service.name !== agyName) continue;
      services++;
      if (service.running) running++;
    }
  }

  const recoveryCount = keys.filter((key) => key.startsWith("recovery:")).length;
  const healthCount = keys.filter((key) => key.startsWith("health:")).length;
  const enabled = scoped.filter(node => node.enabled);
  const connected = enabled.filter(node => {
    const snapshot = scopedSnapshots[node.id];
    return snapshot?.connectivity.state === "ready" && !snapshot.refreshError;
  }).length;
  const connectedText = enabled.length ? "已连接 " + connected + " / " + enabled.length + " 台设备" : "没有启用的设备";
  const parts: string[] = [];
  if (recoveryCount) parts.push(recoveryCount + " 项待恢复");
  if (healthCount) parts.push(healthCount + " 项体检异常");
  const summary = parts.join(" · ");
  const summaryClass = recoveryCount ? "ops-bar-summary--danger" : healthCount ? "ops-bar-summary--warn" : undefined;
  const processes = [
    totalPids ? "Codex 进程 " + totalPids : "",
    services ? "AGY 服务 " + running + " / " + services : "",
  ].filter(Boolean).join("  ·  ");
  const noticeItems = backgroundNotice?.items ?? [];

  const toggle = () => {
    if (!expanded) {
      setUserExpanded(true);
      return;
    }
    // 收起后不因后台状态变化占用工作区。
    setAcked(new Set(keys));
    setUserExpanded(false);
  };

  return (
    <div>
      {backgroundNotice === null ? null : (
        <InlineNotice
          tone={backgroundNotice.tone}
          truncate={noticeItems.length === 0 && backgroundNotice.tone === "ok"}
          action={
            <Button variant="ghost" size="sm" onClick={onClearBackgroundNotice}>
              知道了
            </Button>
          }
        >
          {backgroundNotice.text}
          {noticeItems.length === 0 ? null : (
            <ul style={NOTICE_ITEMS}>
              {noticeItems.map((item) => (
                <li key={item.label} className="truncate">
                  {item.ok ? "✓" : "✕"} {item.label} · {item.detail}
                </li>
              ))}
            </ul>
          )}
        </InlineNotice>
      )}
      <div className="ops-bar">
        <span className="truncate">{connectedText}{summary && <span className={summaryClass} title={summary}> · {summary}</span>}</span>
        <span className="ops-bar-right" style={{ display: "inline-flex", alignItems: "center", gap: "var(--sp-3)" }}>
          <span className="truncate">
            {processes}
          </span>
          <Button
            variant="ghost"
            size="sm"
            aria-expanded={expanded}
            aria-controls={expanded ? panelId : undefined}
            onClick={toggle}
          >
            {expanded ? "收起 ▴" : "运维详情 ▾"}
          </Button>
        </span>
      </div>

      {expanded ? (
        <div className="ops-drawer-panel" id={panelId}>
          <div style={{ display: "flex", alignItems: "center", padding: "var(--sp-2) var(--sp-4)" }}>
            <SegmentedTabs panelId="ops-panel" value={tab} options={TAB_OPTIONS} onChange={setTab} label="运维详情" />
          </div>
          <div role="tabpanel" id="ops-panel" aria-labelledby={"ops-panel-" + tab} tabIndex={0} style={{ padding: "0 var(--sp-4) var(--sp-3)", minHeight: 0 }}>
            {tab === "issues" ? (
              <IssuesPanel nodes={scoped} snapshots={scopedSnapshots} onRefreshNode={onRefreshNode} />
            ) : (
              <ProcessPanel nodes={scoped} snapshots={scopedSnapshots} onRefreshNode={onRefreshNode} />
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}
