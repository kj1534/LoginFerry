import type { RefreshNode } from "../state/snapshotMerge";
// 运维栏「进程与服务」：默认只给聚合进程数，PID 要用户主动展开；
// 服务操作分别选择设备。

import { useState } from "react";

import type { ManagedNode, NodeSnapshot } from "../lib/types";
import { AgyServiceControls } from "./AgyServiceControls";
import { CodexServiceControls } from "./CodexServiceControls";

export interface ProcessPanelProps {
  nodes: ManagedNode[];
  snapshots: Record<string, NodeSnapshot>;
  onRefreshNode: RefreshNode;
}

const META = { fontSize: "var(--fs-meta)", lineHeight: "var(--lh-meta)" } as const;
const MUTED = { ...META, color: "var(--ink-secondary)" } as const;

export function ProcessPanel({ nodes, snapshots, onRefreshNode }: ProcessPanelProps) {
  const [showPids, setShowPids] = useState(false);
  const counts = new Map<string, number>();
  const pids: string[] = [];
  for (const node of nodes) {
    for (const process of snapshots[node.id]?.status.data?.processes ?? []) {
      if (!process.running || !process.pids.length) continue;
      counts.set(process.name, (counts.get(process.name) ?? 0) + process.pids.length);
      for (const pid of process.pids) {
        pids.push(nodes.length > 1 ? `${node.name} · ${pid}` : String(pid));
      }
    }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-4)" }}>
      <section>
        <div style={{ display: "flex", alignItems: "center", gap: "var(--sp-3)" }}>
          <h3>进程</h3>
          <label style={{ display: "inline-flex", alignItems: "center", gap: "var(--sp-1)", ...MUTED }}>
            <input
              type="checkbox"
              checked={showPids}
              onChange={(event) => setShowPids(event.target.checked)}
            />
            显示进程 ID
          </label>
        </div>
        {counts.size === 0 ? (
          <p style={MUTED}>没有读到运行中的进程</p>
        ) : (
          <ul style={{ display: "flex", flexWrap: "wrap", gap: "var(--sp-3)", marginTop: "var(--sp-1)" }}>
            {[...counts].map(([name, count]) => (
              <li key={name} style={{ color: "var(--ink-secondary)" }}>
                {name} 运行中（<span className="tabular-nums">{count}</span> 个进程）
              </li>
            ))}
          </ul>
        )}
        {showPids && pids.length > 0 ? (
          <p
            className="mono tabular-nums"
            style={{ ...META, marginTop: "var(--sp-1)", color: "var(--ink-tertiary)", wordBreak: "break-all" }}
          >
            {pids.join("、")}
          </p>
        ) : null}
      </section>

      <AgyServiceControls
        nodes={nodes}
        snapshots={snapshots}
        onRefreshNode={onRefreshNode}
      />

      <CodexServiceControls
        nodes={nodes}
        snapshots={snapshots}
        onRefreshNode={onRefreshNode}
      />
    </div>
  );
}
