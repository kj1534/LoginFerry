import type { RefreshNode } from "../state/snapshotMerge";
import { useState } from "react";

import type { UiError } from "../copy/errorCopy";
import { mapOutcomeError, mapRuntimeError } from "../copy/errorCopy";
import { describePendingTransaction } from "../copy/healthCopy";
import { deviceActionReason } from "../lib/connectivity";
import { recoverNode } from "../lib/api";
import type { ManagedNode, NodeSnapshot, PendingTransaction } from "../lib/types";
import { snapshotStore } from "../state/snapshotStore";
import { useNodeLock } from "../state/useNodeLock";
import { Button, reasonProps } from "../ui";

interface RecoverRowProps {
  node: ManagedNode;
  transaction: PendingTransaction | null;
  snapshot: NodeSnapshot;
  onRefreshNode: RefreshNode;
}

function RecoverRow({ node, transaction, snapshot, onRefreshNode }: RecoverRowProps) {
  const lock = useNodeLock(node.id);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<UiError | null>(null);

  const recover = async () => {
    setBusy(true);
    setFailure(null);
    try {
      const outcome = await lock.runWithLock("恢复上次切换", () =>
        recoverNode(node.id, transaction?.provider ?? null),
      );
      snapshotStore.bumpOperationsVersion();
      if (!outcome.ok) {
        setFailure(mapOutcomeError(outcome, { reachable: snapshot.connectivity.state !== "unreachable" }));
        return;
      }
      if (outcome.data?.recovered === false) {
        setFailure(mapRuntimeError(outcome.data.message, "恢复没有完成"));
        return;
      }
      await onRefreshNode(node.id);
    } catch (caught) {
      setFailure(mapRuntimeError(caught, "恢复没有完成"));
    } finally {
      setBusy(false);
    }
  };

  const blocked = lock.busyReason;
  const reason = busy ? "正在恢复…" : deviceActionReason(snapshot) ?? blocked;

  return (
    <li className="recovery-row">
      <div>
        <strong>{transaction ? describePendingTransaction(transaction) : "账号文件需要恢复，设备没有返回事务明细。"}</strong>
        {transaction && <p className="field-hint">事务 <code>{transaction.id}</code> · 阶段 <code>{transaction.stage}</code></p>}
        {failure === null ? null : <p className="field-error" role="alert">{failure.title}。{failure.nextAction}</p>}
      </div>
      <Button
        variant="secondary"
        size="sm"
        onClick={() => void recover()}
        {...reasonProps(reason)}
      >
        一键恢复
      </Button>
    </li>
  );
}

export function RecoveryGroup({ node, snapshot, transactions, onRefreshNode }: {
  node: ManagedNode;
  snapshot: NodeSnapshot;
  transactions: PendingTransaction[];
  onRefreshNode: RefreshNode;
}) {
  return (
    <section className="issue-group">
      <header className="issue-group-head">
        <h4>{node.name}</h4>
        <span className="tag tag--warn">{transactions.length || 1} 项待恢复</span>
      </header>
      <ul>{!transactions.length && <RecoverRow transaction={null} {...{ node, snapshot, onRefreshNode }} />}{transactions.map((transaction) => (
        <RecoverRow key={`${transaction.provider}:${transaction.id}`} {...{ node, transaction, snapshot, onRefreshNode }} />
      ))}</ul>
    </section>
  );
}
