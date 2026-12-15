import type { RefreshNode } from "../state/snapshotMerge";
// 待恢复横幅：上次切换没走完时置顶，一键恢复直连 recover_node，并支持跳到运维栏看细节。

import { useState } from "react";

import type { UiError } from "../copy/errorCopy";
import { mapOutcomeError, mapRuntimeError } from "../copy/errorCopy";
import { recoverNode } from "../lib/api";
import type { AccountProvider, ManagedNode, NodeSnapshot } from "../lib/types";
import { snapshotStore } from "../state/snapshotStore";
import { deviceActionReason } from "../lib/connectivity";
import { useNodeLock } from "../state/useNodeLock";
import { Button, InlineNotice, reasonProps } from "../ui";

export interface RecoveryBannerProps {
  node: ManagedNode;
  snapshot: NodeSnapshot;
  onRefreshNode: RefreshNode;
  onOpenOpsBar: () => void;
}

const TITLE = "上次切换没有完成，账号文件可能处于中间状态";

/** 恢复范围按未完成事务的供应商确定；只有恢复标记时交给后端按默认范围处理。 */
function recoverProviders(snapshot: NodeSnapshot): Array<AccountProvider | null> {
  const pending = snapshot.status.data?.pending_transactions ?? [];
  const providers = Array.from(new Set(pending.map((transaction) => transaction.provider)));
  return providers.length > 0 ? providers : [null];
}

export function RecoveryBanner({
  node,
  snapshot,
  onRefreshNode,
  onOpenOpsBar,
}: RecoveryBannerProps) {
  const lock = useNodeLock(node.id);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<UiError | null>(null);

  const recover = async () => {
    setBusy(true);
    setFailure(null);
    let mapped: UiError | null;
    try {
      // 一次锁住整段恢复：目标设备不会在多个 Provider 之间被改掉。
      mapped = await lock.runWithLock("恢复账号状态", async (): Promise<UiError | null> => {
        for (const provider of recoverProviders(snapshot)) {
          const outcome = await recoverNode(node.id, provider);
          if (!outcome.ok) {
            return mapOutcomeError(outcome, { reachable: snapshot.reachable });
          }
          if (outcome.data?.recovered === false) {
            return mapRuntimeError(outcome.data.message, "恢复没有完成");
          }
        }
        return null;
      });
      snapshotStore.bumpOperationsVersion();
      await onRefreshNode(node.id);
    } catch (caught) {
      mapped = mapRuntimeError(caught, "恢复没有完成");
    }
    setFailure(mapped);
    setBusy(false);
  };

  const blocked = deviceActionReason(snapshot) ?? lock.busyReason;
  const reason = busy ? "正在恢复…" : blocked;

  return (
    <InlineNotice
      tone="danger"
      truncate
      action={
        <div style={{ display: "flex", gap: "var(--sp-2)" }}>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void recover()}
            {...reasonProps(reason)}
          >
            一键恢复
          </Button>
          <Button variant="ghost" size="sm" onClick={onOpenOpsBar}>
            查看详情
          </Button>
        </div>
      }
    >
      {failure === null ? TITLE : `${failure.title} · ${failure.nextAction}`}
    </InlineNotice>
  );
}
