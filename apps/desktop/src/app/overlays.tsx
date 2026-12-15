// 浮层装配：切号抽屉与四个弹窗都从当前快照取数据，写操作回调由 `App.tsx` 提供。
//
// 这里不持有业务状态，只把「打开的是谁」翻成各浮层的 props，因此每个浮层都能
// 独立按 `key` 重挂载，切号目标之间的状态彻底隔离。

import { connectionKey } from "../state/snapshotMerge";
import { deviceActionReason } from "../lib/connectivity";
import { useEffect } from "react";

import { AddAccountDialog, ConfirmRemoveDialog, NodeEditDialog, WarmupDialog } from "../dialogs";
import type { AccountProvider, ManagedNode, NodeSnapshot } from "../lib/types";
import { accountEntries } from "../lib/view";
import { currentAliasOf } from "../lib/view";
import type { SwitchTarget } from "../lib/view";
import { SwitchDrawer } from "../switch";

/** 一次切号目标加一个唯一标记：同一个目标再次打开也会重挂载抽屉。 */
export type OpenSwitch = SwitchTarget & { openNonce: number };

export interface AppOverlaysProps {
  nodes: ManagedNode[];
  snapshots: Record<string, NodeSnapshot>;
  switchTarget: OpenSwitch | null;
  onCloseSwitch: () => void;
  /** 切号成功后：定向刷新该设备并让操作记录重读。 */
  onSwitched: (nodeId: string) => void;
  addTarget: { node: ManagedNode; provider: AccountProvider; scope: "desktop" | "headless" } | null;
  onCloseAdd: () => void;
  onAdded: (nodeId: string) => void;
  warmupTarget: ManagedNode | null;
  onCloseWarmup: () => void;
  onWarmupFinished: (nodeId: string) => void;
  editNode: { node: ManagedNode | null } | null;
  onCloseEdit: () => void;
  onSavedEdit: (nodeId: string) => void;
  removeNode: ManagedNode | null;
  onCloseRemove: () => void;
  onRemove: (node: ManagedNode) => Promise<void>;
}

/** 预热弹窗只针对 Codex 隔离运行槽。 */
function headlessSlots(snapshot: NodeSnapshot | undefined): string[] {
  return (snapshot?.status.data?.providers.codex.headless_slots ?? []).map((slot) => slot.alias);
}

export function AppOverlays({
  nodes,
  snapshots,
  switchTarget,
  onCloseSwitch,
  onSwitched,
  addTarget,
  onCloseAdd,
  onAdded,
  warmupTarget,
  onCloseWarmup,
  onWarmupFinished,
  editNode,
  onCloseEdit,
  onSavedEdit,
  removeNode,
  onCloseRemove,
  onRemove,
}: AppOverlaysProps) {
  const matches = (target: ManagedNode) => nodes.find(n =>
    n.id === target.id && connectionKey(n) === connectionKey(target));
  const warmupNode = warmupTarget && matches(warmupTarget);
  const addNode = addTarget && matches(addTarget.node);
  useEffect(() => {
    if (warmupTarget && !warmupNode) onCloseWarmup();
    if (addTarget && !addNode) onCloseAdd();
  }, [warmupTarget, warmupNode, addTarget, addNode, onCloseWarmup, onCloseAdd]);
  // 设备可能在抽屉打开期间被改名或改连接方式：永远用名单里的最新一份。
  const switchNode =
    switchTarget === null
      ? null
      : (matches(switchTarget.node) ?? null);
  useEffect(() => {
    if (switchTarget !== null && switchNode === null) onCloseSwitch();
  }, [switchTarget, switchNode, onCloseSwitch]);

  const switchSnapshot = switchNode === null ? undefined : snapshots[switchNode.id];
  const switchCurrent =
    switchTarget === null
      ? null
      : currentAliasOf(switchSnapshot, switchTarget.provider, switchTarget.scope);
  const targetAccount = !switchTarget || !switchSnapshot?.accounts.ok || switchSnapshot.refreshError ||
    !switchNode?.enabled || switchSnapshot.connectivity.state !== "ready" ? null
    : accountEntries(switchSnapshot.accounts.data).find(account => account.alias === switchTarget.alias
      && account.provider === switchTarget.provider && (account.provider === "agy" ||
        (account.scope === "headless") === (switchTarget.scope === "headless-default"))) ?? null;

  return (
    <>
      {switchTarget === null || switchNode === null ? null : (
        <SwitchDrawer
          key={`${switchNode.id}:${switchTarget.provider}:${switchTarget.scope ?? "agy"}:${switchTarget.alias}:${switchTarget.openNonce}`}
          node={switchNode}
          provider={switchTarget.provider}
          scope={switchTarget.scope}
          alias={switchTarget.alias}
          currentAlias={switchCurrent}
          quota={switchSnapshot?.quota.data ?? null}
          targetAccount={targetAccount}
          openNonce={switchTarget.openNonce}
          onClose={onCloseSwitch}
          onSwitched={onSwitched}
        />
      )}

      {!addTarget || !addNode ? null : (
        <AddAccountDialog
          node={addNode}
          defaultProvider={addTarget.provider} defaultScope={addTarget.scope}
          snapshot={snapshots[addTarget.node.id]}
          onClose={onCloseAdd}
          onAdded={onAdded}
        />
      )}

      {!warmupNode ? null : (
        <WarmupDialog
          node={warmupNode} disabledReason={deviceActionReason(snapshots[warmupNode.id])}
          slots={headlessSlots(snapshots[warmupNode.id])}
          onClose={onCloseWarmup}
          onFinished={onWarmupFinished}
        />
      )}

      {editNode === null ? null : (
        <NodeEditDialog node={editNode.node} nodes={nodes} onClose={onCloseEdit} onSaved={onSavedEdit} />
      )}

      {removeNode === null ? null : (
        <ConfirmRemoveDialog
          target={{ kind: "node", node: removeNode }}
          onClose={onCloseRemove}
          onConfirm={() => onRemove(removeNode)}
        />
      )}
    </>
  );
}
