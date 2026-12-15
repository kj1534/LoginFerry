import { useState } from "react";
import { serviceCodex } from "../lib/api";
import type { ManagedNode } from "../lib/types";
import { needsRecovery } from "../lib/view";
import { connectionKey } from "../state/snapshotMerge";
import { snapshotStore, useSnapshotStore } from "../state/snapshotStore";
import { useNodeLock } from "../state/useNodeLock";
import { Button, reasonProps } from "../ui";

// 只有切换完毕、已回读目标且用户明确点击时才请求打开应用。不会自动重启运行中的程序。
export function OpenCodexAfterSwitch({ node, endpoint, alias }: { node: ManagedNode; endpoint: string; alias: string }) {
  const lock = useNodeLock(node.id);
  const { snapshots } = useSnapshotStore();
  const [note, setNote] = useState<string | null>(null);
  const [opened, setOpened] = useState(false);
  const state = snapshots[node.id];
  const ready = node.enabled && state?.connectivity.state === "ready" && !state.refreshError
    && connectionKey(node) === connectionKey(state.node) && !needsRecovery(state)
    && state.status.ok && state.status.data?.providers.codex.active === alias;
  const open = async () => {
    if (!ready || opened || lock.busyReason || snapshotStore.getState().snapshots[node.id] !== state) return;
    const failure = "账号已切换，但未确认 Codex 已启动。请检查应用安装或手动打开。";
    let message = failure;
    try {
      const result = await lock.runWithLock("启动 Codex 桌面端", () =>
        serviceCodex({ node_id: node.id, action: "start", expected_endpoint: endpoint }));
      if (result.ok && result.data?.action === "start" && result.data.service.name === "codex" && result.data.service.running) {
        message = "已检测到 Codex 进程。请在应用内核对当前账号。";
        setOpened(true);
      }
    } catch {
      // 启动失败不能覆盖已经完成的账号切换。
    }
    setNote(message);
    snapshotStore.bumpOperationsVersion();
    snapshotStore.setBackgroundNotice({ tone: message === failure ? "warn" : "ok", text: node.name + " · " + message });
    void snapshotStore.refreshNodeState(node.id);
  };
  const blocked = lock.busyReason ?? (ready ? null : "尚未从这台设备确认目标账号，请刷新状态后核对");
  return (
    <div>
      {!opened && <Button variant="primary" onClick={() => void open()} {...reasonProps(blocked)}>打开 Codex 桌面端</Button>}
      <p role="status" className="field-hint">{note ?? blocked ?? ("设备已读回当前账号 " + alias + "，仍需在应用内确认登录状态。")}</p>
    </div>
  );
}
