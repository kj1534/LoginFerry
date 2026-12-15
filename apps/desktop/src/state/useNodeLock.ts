// 节点级互斥锁：确认切号、预热、恢复、账号增删、删除设备等写操作先抢锁；
// 刷新操作不加锁、也不被锁阻塞。

import { useCallback, useSyncExternalStore } from "react";

export interface LockInfo {
  reason: string;
}

/** 设备被占用时的按钮禁用原因；所有入口共用这一句。 */
const busySentence = (reason: string): string => `这台设备正在${reason}，完成后再试`;

/** 抢锁失败时抛出：调用方据此把按钮设为 `aria-disabled` 并给出原因。 */
export class NodeBusyError extends Error {
  constructor(
    readonly nodeId: string,
    readonly reason: string,
  ) {
    super(`${busySentence(reason)}。`);
    this.name = "NodeBusyError";
  }
}

export interface NodeLock {
  /** 这台设备正被哪个操作占用（`这台设备正在…，完成后再试`）；空闲时为 `null`。 */
  busyReason: string | null;
  runWithLock: <T>(reason: string, task: () => Promise<T>) => Promise<T>;
}

const locks = new Map<string, LockInfo>();
const listeners = new Set<() => void>();

function emit(): void {
  for (const listener of listeners) {
    listener();
  }
}

export function getNodeLock(nodeId: string): LockInfo | null {
  return locks.get(nodeId) ?? null;
}

export function acquireNodeLock(nodeId: string, reason: string): boolean {
  if (locks.has(nodeId)) {
    return false;
  }
  locks.set(nodeId, { reason });
  emit();
  return true;
}

export function releaseNodeLock(nodeId: string): void {
  if (locks.delete(nodeId)) {
    emit();
  }
}

export function subscribeNodeLock(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/** 抢锁 → 执行 → 无论成功失败都释放，异常（包括同步抛出）不会把设备永久锁死。 */
export async function withNodeLock<T>(
  nodeId: string,
  reason: string,
  task: () => Promise<T>,
): Promise<T> {
  const holder = getNodeLock(nodeId);
  if (!acquireNodeLock(nodeId, reason)) {
    throw new NodeBusyError(nodeId, holder?.reason ?? reason);
  }
  try {
    return await task();
  } finally {
    releaseNodeLock(nodeId);
  }
}

/** 组件侧入口：把 `withNodeLock` 绑定到当前设备。 */
export function useNodeLock(nodeId: string): NodeLock {
  const info = useSyncExternalStore(
    subscribeNodeLock,
    () => getNodeLock(nodeId),
    () => null,
  );
  const runWithLock = useCallback(
    <T>(reason: string, task: () => Promise<T>): Promise<T> =>
      withNodeLock(nodeId, reason, task),
    [nodeId],
  );
  return {
    busyReason: info === null ? null : busySentence(info.reason),
    runWithLock,
  };
}
