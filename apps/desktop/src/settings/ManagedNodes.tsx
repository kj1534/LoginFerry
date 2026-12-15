// 纳管设备表：别名、连接方式、连接地址、分组、启用开关与编辑 / 移除。
//
// 启用开关直接写回后端（同样要抢设备锁）；设备正忙时开关与编辑 / 移除都用无障碍禁用，
// 保留焦点并说明原因。

import { useId, useState } from "react";

import { mapRuntimeError } from "../copy/errorCopy";
import type { UiError } from "../copy/errorCopy";
import { endpointLabel, targetKindLabel } from "../copy/glossary";
import { listNodes, upsertNode } from "../lib/api";
import type { ManagedNode } from "../lib/types";
import { snapshotStore } from "../state/snapshotStore";
import { useNodeLock, withNodeLock } from "../state/useNodeLock";
import { Button, ErrorBlock, SkeletonGroup, reasonProps } from "../ui";

export interface ManagedNodesProps {
  nodes: ManagedNode[];
  loading: boolean;
  onOpenEditNode: (node: ManagedNode | null) => void;
  onOpenRemoveNode: (node: ManagedNode) => void;
}

interface RowProps {
  node: ManagedNode;
  busy: boolean;
  onToggleEnabled: (node: ManagedNode, enabled: boolean) => void;
  onOpenEditNode: (node: ManagedNode) => void;
  onOpenRemoveNode: (node: ManagedNode) => void;
}

function NodeRow({ node, busy, onToggleEnabled, onOpenEditNode, onOpenRemoveNode }: RowProps) {
  const lock = useNodeLock(node.id);
  const reasonId = useId();
  const reason = lock.busyReason;
  const endpoint = endpointLabel(node.target);

  return (
    <tr>
      <td className="truncate" title={node.name}>
        {node.name}
      </td>
      <td>{node.os_hint === "wsl-windows" ? "经 WSL 管 Windows" : targetKindLabel(node.target)}</td>
      <td className="mono truncate" title={endpoint}>
        {endpoint}
      </td>
      <td className="truncate" title={node.group ?? undefined}>
        {node.group ?? "—"}
      </td>
      <td>
        <input
          type="checkbox"
          checked={node.enabled}
          disabled={busy}
          aria-label={`启用 ${node.name}`}
          aria-disabled={reason === null ? undefined : true}
          aria-describedby={reason === null ? undefined : reasonId}
          title={reason ?? undefined}
          onChange={(event) => {
            if (reason !== null) return;
            onToggleEnabled(node, event.target.checked);
          }}
        />
        {reason === null ? null : (
          <span id={reasonId} className="sr-only">
            {reason}
          </span>
        )}
      </td>
      <td>
        <span style={{ display: "inline-flex", gap: "var(--sp-1)" }}>
          <Button variant="ghost" size="sm" onClick={() => onOpenEditNode(node)}
            {...reasonProps(reason)}>
            编辑
          </Button>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => onOpenRemoveNode(node)}
            {...reasonProps(reason)}
          >
            移除
          </Button>
        </span>
      </td>
    </tr>
  );
}

export function ManagedNodes({
  nodes,
  loading,
  onOpenEditNode,
  onOpenRemoveNode,
}: ManagedNodesProps) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [failure, setFailure] = useState<UiError | null>(null);

  const toggleEnabled = async (node: ManagedNode, enabled: boolean) => {
    setBusyId(node.id);
    setFailure(null);
    try {
      await withNodeLock(node.id, "更新设备状态", () => snapshotStore.mutateRoster(async apply => {
        const latest = (await listNodes()).find(n => n.id === node.id);
        if (!latest) throw new Error("设备已被移除");
        const result = await upsertNode({ ...latest, enabled });
        if (result.rejected_probe) {
          onOpenEditNode(node);
          setFailure({ ...mapRuntimeError("请在编辑设备中启用并检查。"), title: "设备检查未通过", nextAction: "请检查程序路径后再启用。" });
          return;
        }
        apply(result);
        if (enabled) void snapshotStore.refreshNodeState(node.id);
        snapshotStore.bumpOperationsVersion();
      }));
    } catch (error) {
      setFailure(mapRuntimeError(error, enabled ? "没能启用这台设备" : "没能停用这台设备"));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <section>
      <div className="section-header">
        <h2>纳管设备</h2>
        <Button variant="secondary" onClick={() => onOpenEditNode(null)}>
          + 添加设备
        </Button>
      </div>

      {failure === null ? null : (
        <ErrorBlock
          title={failure.title}
          nextAction={failure.nextAction}
          detail={failure.detail}
        />
      )}

      {loading ? (
        <SkeletonGroup lines={3} label="正在读取纳管设备" />
      ) : nodes.length === 0 ? (
        <p style={{ color: "var(--ink-tertiary)" }}>
          还没有纳管设备。展开下面的「扫描可纳管的设备」，或者点「+ 添加设备」手动填一台。
        </p>
      ) : (
        <table className="data-table">
          <caption className="sr-only">已纳管的设备</caption>
          <colgroup>
            <col />
            <col style={{ width: 88 }} />
            <col style={{ width: "25%" }} />
            <col style={{ width: 80 }} />
            <col style={{ width: 64 }} />
            <col style={{ width: 124 }} />
          </colgroup>
          <thead>
            <tr>
              <th scope="col">别名</th>
              <th scope="col">连接方式</th>
              <th scope="col">连接地址</th>
              <th scope="col">分组</th>
              <th scope="col">启用</th>
              <th scope="col">操作</th>
            </tr>
          </thead>
          <tbody>
            {nodes.map((node) => (
              <NodeRow
                key={node.id}
                node={node}
                busy={busyId === node.id}
                onToggleEnabled={(target, enabled) => void toggleEnabled(target, enabled)}
                onOpenEditNode={onOpenEditNode}
                onOpenRemoveNode={onOpenRemoveNode}
              />
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
