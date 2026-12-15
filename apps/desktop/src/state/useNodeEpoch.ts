// 单设备 epoch 的 React 读取入口：任何在途请求都该用它与自己的 ticket 比对。

import { useSyncExternalStore } from "react";

import { snapshotStore } from "./snapshotStore";

/** 当前设备的 epoch；没有快照时是 0。 */
export function useNodeEpoch(nodeId: string): number {
  return useSyncExternalStore(
    snapshotStore.subscribe,
    () => snapshotStore.getNodeEpoch(nodeId),
    () => 0,
  );
}
