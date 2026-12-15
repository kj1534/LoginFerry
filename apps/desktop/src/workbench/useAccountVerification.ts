import { useLayoutEffect, useRef, useState } from "react";
import { mapOutcomeError, mapRuntimeError } from "../copy/errorCopy";
import { accountVerify } from "../lib/api";
import { actionData } from "../lib/view";
import { snapshotStore } from "../state/snapshotStore";
import { useNodeLock } from "../state/useNodeLock";
import type { AccountRowMenuProps } from "./AccountRowMenu";

export function useAccountVerification({ node, provider, alias, scope, onNote, onActionResult, onRefreshNode }:
  Pick<AccountRowMenuProps, "node" | "provider" | "alias" | "scope" | "onNote" | "onActionResult" | "onRefreshNode">) {
  const lock = useNodeLock(node.id);
  const generation = useRef(0);
  useLayoutEffect(() => () => { generation.current++; }, [node.id, provider, scope, alias]);
  const [actionNotice, setActionNotice] = useState<{ url: string; email: string } | null>(null);
  const verify = async () => {
    const ticket = ++generation.current;
    const revision = snapshotStore.getState().configRevision[node.id];
    const stale = () => ticket !== generation.current || revision !== snapshotStore.getState().configRevision[node.id];
    try {
      const call = { node_id: node.id, provider, alias, scope };
      const outcome = await lock.runWithLock("验证账号", () => accountVerify(call));
      snapshotStore.bumpOperationsVersion();
      if (stale()) return;
      const action = actionData(outcome.data);
      if (action && (action.provider !== provider || action.alias !== alias || (scope && action.scope !== scope))) {
        onNote("验证结果与当前账号不一致，请刷新设备。", "warn");
        return;
      }
      if (action !== null && onActionResult) onActionResult(action);
      if (onActionResult === undefined) {
        const url = action?.action_url?.trim() ?? "";
        setActionNotice(url === "" ? null : { url, email: action?.action_email ?? "" });
      }
      // 账号动作页链接说明账号本身还能用，只是要先过一遍 Google 的验证。
      const needsAction = action?.action_required === true || (action?.action_url ?? "") !== "";
      if (!needsAction && (!outcome.ok || action?.verified == null)) {
        onNote(outcome.ok ? "未能确认账号状态，请重新验证" : mapOutcomeError(outcome).title, "warn");
        return;
      }
      onNote(needsAction ? "需要完成账号验证" : action?.verified === false ? "这个账号需要重新登录" : "账号可以正常使用",
        needsAction || action?.verified === false ? "warn" : "ok");
      await onRefreshNode(node.id);
    } catch (caught) {
      if (!stale()) onNote(mapRuntimeError(caught, "验证没有完成").title, "warn");
    }
  };

  return { verify, actionNotice, dismiss: () => setActionNotice(null) };
}
