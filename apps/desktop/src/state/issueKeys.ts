// 异常键与底部运维栏展开派生（对照 docs/desktop-ui-design.md 第 3.4 节）。
//
// 键的三种来源：需要恢复、未完成事务、体检失败。离线设备不算异常，也不产生键。

import type { ManagedNode, NodeSnapshot } from "../lib/types";

export const ISSUE_KIND = {
  recovery: "recovery",
  pending: "pending",
  health: "health",
} as const;

export function recoveryKey(nodeId: string, provider: string): string {
  return `recovery:${nodeId}:${provider}`;
}

export function pendingKey(nodeId: string, transactionId: string): string {
  return `pending:${nodeId}:${transactionId}`;
}

export function healthKey(nodeId: string, check: string): string {
  return `health:${nodeId}:${check}`;
}

/** 只有恢复标记、事务清单已空时的占位 Provider：仍是一条待恢复异常。 */
const PENDING_RECOVERY = "pending";

/**
 * 收集当前所有异常键。
 *
 * 顺序由设备列表顺序决定，因此同一份快照永远得到同一组键：
 * 先按 Provider 的待恢复键，再逐条未完成事务，最后逐项失败体检。
 */
export function collectIssueKeys(
  snapshots: Record<string, NodeSnapshot>,
  nodes: ManagedNode[],
): string[] {
  const keys: string[] = [];
  for (const node of nodes) {
    const snapshot = snapshots[node.id];
    if (snapshot?.connectivity.state !== "ready") {
      continue;
    }
    const status = snapshot.status.data;
    const transactions = status?.pending_transactions ?? [];
    for (const provider of new Set(transactions.map((transaction) => transaction.provider))) {
      keys.push(recoveryKey(node.id, provider));
    }
    for (const transaction of transactions) {
      keys.push(pendingKey(node.id, transaction.id));
    }
    if (status?.recovery_required === true && transactions.length === 0) {
      keys.push(recoveryKey(node.id, PENDING_RECOVERY));
    }
    for (const check of snapshot.doctor.data?.checks ?? []) {
      if (check.status === "fail") {
        keys.push(healthKey(node.id, check.check));
      }
    }
  }
  return keys;
}

/**
 * 带出现次数的异常键：`key#1`、`key#2`。
 *
 * 同一个异常消失后再复发会拿到新的序号，界面就能把新一轮提醒当成新内容而不是旧提醒。
 */
export function collectIssueOccurrences(
  snapshots: Record<string, NodeSnapshot>,
  nodes: ManagedNode[],
  issueEpochs: Readonly<Record<string, number>>,
): string[] {
  return collectIssueKeys(snapshots, nodes).map((key) => `${key}#${issueEpochs[key] ?? 1}`);
}

/**
 * 工作台顶部 `RecoveryBanner` 已经承载的键。
 *
 * 这两类键不再让运维栏自动弹开，避免同一条待恢复事务在横幅和运维栏里各说一遍。
 */
export function recoveryBannerKeys(
  nodeId: string,
  snapshots: Record<string, NodeSnapshot>,
): ReadonlySet<string> {
  const keys = new Set<string>();
  const status = snapshots[nodeId]?.status.data;
  const transactions = status?.pending_transactions ?? [];
  for (const transaction of transactions) {
    keys.add(recoveryKey(nodeId, transaction.provider));
    keys.add(pendingKey(nodeId, transaction.id));
  }
  if (status?.recovery_required === true && transactions.length === 0) {
    keys.add(recoveryKey(nodeId, PENDING_RECOVERY));
  }
  return keys;
}

/**
 * 只留下仍然存在的异常键的确认记录：异常消失后确认也消失，
 * 下一次复现时才会重新提醒，解决过程也不会反复弹开运维栏。
 */
export function pruneAckedKeys(
  acked: ReadonlySet<string>,
  currentKeys: readonly string[],
): Set<string> {
  const current = new Set(currentKeys);
  return new Set([...acked].filter((key) => current.has(key)));
}

/**
 * 运维栏是否展开：用户手动开合优先；否则只在出现
 * 「未被确认、也没被顶部横幅承载」的新异常键时自动展开。
 */
export function deriveOpsBarExpanded(
  allKeys: readonly string[],
  ackedKeys: ReadonlySet<string>,
  suppressedKeys: ReadonlySet<string>,
  userExpanded: boolean | null,
): boolean {
  if (userExpanded !== null) {
    return userExpanded;
  }
  return allKeys.some((key) => !ackedKeys.has(key) && !suppressedKeys.has(key));
}
