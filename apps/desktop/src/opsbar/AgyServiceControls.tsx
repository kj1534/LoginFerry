import type { RefreshNode } from "../state/snapshotMerge";
// 运维栏「AGY 服务」：启停升级与日志都在这里，操作全部先抢节点锁，结果用人话展示。

import { agyServiceName, deviceActionReason } from "../lib/connectivity";
import { useState } from "react";

import type { UiError } from "../copy/errorCopy";
import { mapOutcomeError, mapRuntimeError } from "../copy/errorCopy";
import { serviceAgy } from "../lib/api";
import type { ManagedNode, NodeSnapshot, ServiceAction } from "../lib/types";
import { snapshotStore } from "../state/snapshotStore";
import { useNodeLock } from "../state/useNodeLock";
import { Button, ErrorBlock, InlineNotice, reasonProps } from "../ui";

interface ServiceTargetProps {
  /** 当前聚焦的设备；没有纳管设备时为 `null`。 */
  node: ManagedNode | null;
  snapshot: NodeSnapshot | undefined;
  onRefreshNode: RefreshNode;
}

export interface AgyServiceControlsProps {
  nodes: ManagedNode[];
  snapshots: Record<string, NodeSnapshot>;
  onRefreshNode: RefreshNode;
}

const META = { fontSize: "var(--fs-meta)", lineHeight: "var(--lh-meta)" } as const;
const MUTED = { ...META, color: "var(--ink-secondary)" } as const;

const ACTIONS: ReadonlyArray<{ action: ServiceAction; label: string; running: string }> = [
  { action: "start", label: "启动", running: "正在启动…" },
  { action: "stop", label: "停止", running: "正在停止…" },
  { action: "restart", label: "重启", running: "正在重启…" },
  { action: "logs", label: "查看日志", running: "正在读取日志…" },
  { action: "upgrade", label: "升级", running: "正在升级…" },
];

export function AgyServiceControls({ nodes, snapshots, onRefreshNode }: AgyServiceControlsProps) {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const node = nodes.find(({ id }) => id === selectedNodeId)
    ?? nodes.find(({ target }) => target.kind === "local") ?? nodes[0] ?? null;
  const snapshot = node === null ? undefined : snapshots[node.id];
  const name = agyServiceName(snapshot?.host?.os ?? node?.os_hint);
  const service = snapshot?.status.data?.services.find((entry) => entry.name === name) ?? null;
  // 只有 Linux / WSL 会报这个字段：`false` 时服务会在会话结束后被带走。
  const lingerEnabled = snapshot?.status.data?.providers.agy.linger_enabled ?? null;

  return (
    <section>
      <div style={{ display: "flex", alignItems: "center", gap: "var(--sp-2)", minWidth: 0 }}>
        <h3>AGY 服务</h3>
        <span className={service?.running === false ? "tag tag--warn" : "tag"}>
          {service === null ? "状态未知" : service.running ? "运行中" : "没有运行"}
        </span>
        {node !== null && (nodes.length > 1 ? (
          <select className="field-select" aria-label="选择 AGY 服务所属设备" value={node.id}
            onChange={(event) => setSelectedNodeId(event.target.value)}>
            {nodes.map((candidate) => (
              <option key={candidate.id} value={candidate.id}>{candidate.name}</option>
            ))}
          </select>
        ) : (
          <span className="truncate" style={{ ...META, color: "var(--ink-tertiary)" }}>{node.name}</span>
        ))}
      </div>
      <AgyServiceActions key={node?.id} node={node} snapshot={snapshot} lingerEnabled={lingerEnabled}
        onRefreshNode={onRefreshNode} />
    </section>
  );
}

function AgyServiceActions({
  node, snapshot, lingerEnabled, onRefreshNode,
}: ServiceTargetProps & { lingerEnabled: boolean | null }) {
  const lock = useNodeLock(node?.id ?? "no-node");
  const [busy, setBusy] = useState<ServiceAction | null>(null);
  const [failure, setFailure] = useState<UiError | null>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [note, setNote] = useState<string | null>(null);

  const run = async (action: ServiceAction) => {
    if (node === null) {
      return;
    }
    setBusy(action);
    setFailure(null);
    setNote(null);
    try {
      const outcome = await lock.runWithLock("操作 AGY 服务", () =>
        serviceAgy({ node_id: node.id, action, lines: action === "logs" ? 200 : null }),
      );
      snapshotStore.bumpOperationsVersion();
      if (!outcome.ok) {
        setFailure(mapOutcomeError(outcome, snapshot === undefined ? undefined : { reachable: snapshot.reachable }));
        return;
      }
      setLogs(outcome.data?.logs ?? []);
      setNote(action === "logs" ? "日志已更新" : "服务状态已更新");
      await onRefreshNode(node.id);
    } catch (error) {
      setFailure(mapRuntimeError(error, "没能操作 AGY 服务"));
    } finally {
      setBusy(null);
    }
  };

  const blocked =
    node === null
      ? "还没有纳管的设备"
      : deviceActionReason(snapshot) ?? lock.busyReason;

  const windows = (snapshot?.host?.os ?? node?.os_hint) === "windows";
  const windowsReason = "Windows 上的 AGY 由桌面端管理，后台服务操作适用于 Linux / WSL。";

  return (
    <>
      <div style={{ display: "flex", flexWrap: "wrap", gap: "var(--sp-2)", marginTop: "var(--sp-2)" }}>
        {ACTIONS.map((entry) => {
          const reason = busy === entry.action ? entry.running : windows
            ? entry.action === "upgrade" ? "Windows 上请在终端运行 agy update。" : windowsReason
            : blocked;
          return (
            <Button
              key={entry.action}
              variant="ghost"
              size="sm"
              onClick={() => void run(entry.action)}
              {...reasonProps(reason)}
            >
              {entry.label}
            </Button>
          );
        })}
      </div>
      {windows ? <p className="field-hint">{windowsReason} 升级可在终端运行 agy update。</p> : null}
      {!windows && lingerEnabled === false ? (
        <div style={{ marginTop: "var(--sp-2)" }}>
          <InlineNotice tone="sunken" className="tabular-nums"
            action={
              <Button variant="ghost" size="sm" onClick={() => void run("enable_linger")}
                description="让 AGY 服务在断开连接后继续运行。"
                {...reasonProps(busy === "enable_linger" ? "正在开启…" : blocked)}>
                {busy === "enable_linger" ? "正在开启…" : "开启后台保活"}
              </Button>
            }>
            未开启后台保活（Linger），断开连接后服务可能随会话退出
          </InlineNotice>
        </div>
      ) : null}
      {note === null ? null : (
        <p role="status" style={MUTED}>
          {note}
        </p>
      )}
      {failure === null ? null : (
        <ErrorBlock title={failure.title} nextAction={failure.nextAction} detail={failure.detail} />
      )}
      {logs.length === 0 ? null : (
        <pre
          className="mono tabular-nums"
          style={{
            ...META,
            marginTop: "var(--sp-2)",
            padding: "var(--sp-2)",
            maxHeight: 160,
            overflowY: "auto",
            overscrollBehavior: "contain",
            background: "var(--surface-sunken)",
            borderRadius: "var(--r-sm)",
            whiteSpace: "pre-wrap",
            wordBreak: "break-all",
          }}
        >
          {logs.join("\n")}
        </pre>
      )}
    </>
  );
}
