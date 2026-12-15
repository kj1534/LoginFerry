import type { RefreshNode } from "../state/snapshotMerge";
// 运维栏「Codex 桌面端」：启停桌面端 Codex，状态取自进程快照；操作先抢节点锁。

import { deviceActionReason } from "../lib/connectivity";
import { useState } from "react";

import type { UiError } from "../copy/errorCopy";
import { mapOutcomeError, mapRuntimeError } from "../copy/errorCopy";
import { serviceCodex } from "../lib/api";
import type { ManagedNode, NodeSnapshot, ServiceAction } from "../lib/types";
import { snapshotStore } from "../state/snapshotStore";
import { useNodeLock } from "../state/useNodeLock";
import { Button, ErrorBlock, reasonProps } from "../ui";

export interface CodexServiceControlsProps {
  nodes: ManagedNode[];
  snapshots: Record<string, NodeSnapshot>;
  onRefreshNode: RefreshNode;
}

interface CodexServiceActionsProps {
  node: ManagedNode | null;
  snapshot: NodeSnapshot | undefined;
  running: boolean;
  onRefreshNode: RefreshNode;
}

const META = { fontSize: "var(--fs-meta)", lineHeight: "var(--lh-meta)" } as const;
const MUTED = { ...META, color: "var(--ink-secondary)" } as const;

/** 只看进程：桌面端 Codex 没有常驻服务，有没有进程就是有没有在跑。 */
function codexPids(snapshot: NodeSnapshot | undefined): number[] {
  const process = snapshot?.status.data?.processes.find((entry) => entry.name === "codex");
  return process?.pids ?? [];
}

export function CodexServiceControls({
  nodes, snapshots, onRefreshNode,
}: CodexServiceControlsProps) {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const node = nodes.find(({ id }) => id === selectedNodeId)
    ?? nodes.find(({ target }) => target.kind === "local") ?? nodes[0] ?? null;
  const snapshot = node === null ? undefined : snapshots[node.id];
  const running = codexPids(snapshot).length > 0;

  return (
    <section>
      <div style={{ display: "flex", alignItems: "center", gap: "var(--sp-2)", minWidth: 0 }}>
        <h3>Codex 桌面端</h3>
        <span className={running ? "tag" : "tag tag--warn"}>{snapshot?.status.data == null ? "状态未知" : running ? "运行中" : "未运行"}</span>
        {node !== null && (nodes.length > 1 ? (
          <select className="field-select" aria-label="选择 Codex 桌面端所属设备" value={node.id}
            onChange={(event) => setSelectedNodeId(event.target.value)}>
            {nodes.map((candidate) => (
              <option key={candidate.id} value={candidate.id}>{candidate.name}</option>
            ))}
          </select>
        ) : (
          <span className="truncate" style={{ ...META, color: "var(--ink-tertiary)" }}>{node.name}</span>
        ))}
      </div>
      <CodexServiceActions key={node?.id} node={node} snapshot={snapshot} running={running}
        onRefreshNode={onRefreshNode} />
    </section>
  );
}

function CodexServiceActions({ node, snapshot, running, onRefreshNode }: CodexServiceActionsProps) {
  const lock = useNodeLock(node?.id ?? "no-node");
  const [busy, setBusy] = useState<ServiceAction | null>(null);
  const [failure, setFailure] = useState<UiError | null>(null);
  const [note, setNote] = useState<string | null>(null);

  const run = async (action: ServiceAction) => {
    if (node === null) return;
    setBusy(action);
    setFailure(null);
    setNote(null);
    try {
      const outcome = await lock.runWithLock("操作 Codex 桌面端", () =>
        serviceCodex({ node_id: node.id, action }),
      );
      snapshotStore.bumpOperationsVersion();
      if (!outcome.ok) {
        setFailure(mapOutcomeError(outcome, snapshot === undefined ? undefined : { reachable: snapshot.reachable }));
        return;
      }
      if (action === "start") {
        setNote(outcome.data?.service.running ? "Codex 已启动" : "未检测到 Codex 桌面端正在运行");
      } else {
        setNote(outcome.data?.service.running === false ? "Codex 已停止" : "未确认 Codex 已停止");
      }
      await onRefreshNode(node.id);
    } catch (error) {
      setFailure(mapRuntimeError(error, "没能操作 Codex 桌面端"));
    } finally {
      setBusy(null);
    }
  };

  const blocked =
    node === null
      ? "还没有纳管的设备"
      : deviceActionReason(snapshot) ?? lock.busyReason;
  const actions: ReadonlyArray<{ action: ServiceAction; label: string; running: string; hint: string | null }> = [
    { action: "start", label: "启动 Codex 桌面端", running: "正在启动…", hint: running ? "Codex 已经在运行" : null },
    { action: "stop", label: "停止 Codex 桌面端", running: "正在停止…", hint: running ? null : "Codex 还没运行" },
  ];

  return (
    <>
      <div style={{ display: "flex", flexWrap: "wrap", gap: "var(--sp-2)", marginTop: "var(--sp-2)" }}>
        {actions.map((entry) => {
          const reason = busy === entry.action ? entry.running : blocked ?? entry.hint;
          return (
            <Button key={entry.action} variant="ghost" size="sm" onClick={() => void run(entry.action)}
              description={entry.action === "start" ? "启动这台设备的 Codex 桌面端，最多等待 8 秒确认启动。"
                : "停止这台设备的所有 Codex 进程。正在运行的会话会中断。"}
              {...reasonProps(reason)}>
              {entry.label}
            </Button>
          );
        })}
      </div>
      {note === null ? null : (
        <p role="status" style={MUTED}>
          {note}
        </p>
      )}
      {failure === null ? null : (
        <ErrorBlock title={failure.title} nextAction={failure.nextAction} detail={failure.detail} />
      )}
    </>
  );
}
