import type { RefreshNode } from "../state/snapshotMerge";
import type { ManagedNode, NodeSnapshot } from "../lib/types";
import { snapshotStore, useSnapshotStore } from "../state/snapshotStore";
import { Button } from "../ui";
import { HealthCheckList } from "./HealthCheckList";
import { RecoveryGroup } from "./RecoveryGroup";

export interface IssuesPanelProps {
  nodes: ManagedNode[];
  snapshots: Record<string, NodeSnapshot>;
  onRefreshNode: RefreshNode;
}

export function IssuesPanel({ nodes, snapshots, onRefreshNode }: IssuesPanelProps) {
  const pending = nodes.flatMap((node) => {
    const snapshot = snapshots[node.id];
    const transactions = snapshot?.status.data?.pending_transactions ?? [];
    return snapshot?.connectivity.state === "ready" && (transactions.length > 0 || snapshot.status.data?.recovery_required) ? [{ node, snapshot, transactions }] : [];
  });
  const busy = useSnapshotStore().runningDoctors;
  const doctors = nodes.filter(node => node.enabled && snapshots[node.id]?.connectivity.state === "ready");
  return (
    <div className="issues-panel">
      <section>
        <h3>待恢复</h3>
        {pending.length === 0 ? <p className="field-hint">没有未完成的切换</p> : null}
        {pending.map(({ node, snapshot, transactions }) => (
          <RecoveryGroup key={node.id} {...{ node, snapshot, transactions, onRefreshNode }} />
        ))}
      </section>
      <section>
        <h3>体检</h3>
        {!doctors.length && <p className="field-hint">没有可体检的在线设备。</p>}
        {doctors.map(node => {
          const doctor = snapshots[node.id]!.doctor;
          return <div key={node.id}>
            <div className="page-actions">
              <span>{node.name}</span>
              <Button size="sm" disabled={!!busy?.[node.id]} onClick={() => void snapshotStore.runDoctor(node)}>
                {busy?.[node.id] ? "体检中…" : doctor.ok && !doctor.data ? "开始体检" : "重新体检"}
              </Button>
            </div>
            {!doctor.ok && !doctor.data && <p className="field-error">体检未完成，请检查连接。</p>}
            {doctor.data && <HealthCheckList name={node.name} checks={doctor.data.checks} />}
          </div>;
        })}
      </section>
    </div>
  );
}
