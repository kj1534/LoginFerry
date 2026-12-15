// 视图派生层：把协议数据折算成界面直接可用的判断与数字。
// 只做纯计算，不发起调用、不依赖 React，由 `view.test.ts` 从调用方视角覆盖。

import { quotaFailureSummary } from "./quotaProblems";
import { connectivityCopy } from "./connectivity";
import { isAccountsList } from "./types";
import type {
  AccountActionData,
  AccountEntry,
  AccountProvider,
  AccountsData,
  ManagedNode,
  NodeSnapshot,
  SwitchScope,
} from "./types";

export type Tone = "neutral" | "info" | "success" | "warning" | "error";

/** 切号抽屉的打开目标：作用域随账号所在作用域走，AGY 固定为 `null`。 */
export interface SwitchTarget {
  node: ManagedNode;
  provider: AccountProvider;
  alias: string;
  scope: SwitchScope | null;
}

/* ------------------------------ 节点健康 ------------------------------ */

export type FieldKey = "status" | "quota" | "accounts" | "doctor";
export const FIELD_LABEL: Record<FieldKey, string> = {
  status: "状态", quota: "额度", accounts: "账号", doctor: "体检",
};

const FIELDS: readonly FieldKey[] = ["status", "quota", "accounts", "doctor"];

export type NodeHealthState = "online" | "degraded" | "offline" | "missing_acct" | "acct_error";

export interface NodeHealth {
  state: NodeHealthState;
  label: string;
  tone: Tone;
  /** 离线或部分失败的具体原因；健康节点为空数组。 */
  reasons: string[];
  failed: FieldKey[];
}

/** 不可达记为离线（中性色，离线不是错误）；可达但任一查询失败记为部分失败。 */
export function nodeHealth(snapshot: NodeSnapshot): NodeHealth {
  const quotaProblem = quotaFailureSummary(snapshot);
  const failed = FIELDS.filter(field => field === "quota"
    ? snapshot.retainedQuotaAt !== null && (!snapshot.quota.ok || !!quotaProblem) : !snapshot[field].ok);
  const { state, summary } = snapshot.connectivity;
  if (state === "missing_acct" || state === "acct_error") {
    const copy = connectivityCopy(state);
    return { state, label: copy.label, tone: "warning", reasons: summary ? [summary] : [], failed };
  }
  if (state === "unreachable") {
    const seen = new Set<string>(summary ? [summary] : []);
    for (const field of failed) {
      const text = snapshot[field].error?.trim();
      if (text) seen.add(text);
    }
    const reasons = seen.size > 0 ? [...seen] : ["设备没有响应"];
    return { state: "offline", label: "离线", tone: "neutral", reasons, failed };
  }
  if (failed.length > 0) {
    const reasons = failed.map(
      (field) => field === "quota" && quotaProblem ? quotaProblem
        : `${FIELD_LABEL[field]}：${snapshot[field].error?.trim() || "未返回结果"}`,
    );
    return { state: "degraded", label: "部分失败", tone: "warning", reasons, failed };
  }
  return { state: "online", label: "在线", tone: "success", reasons: [], failed: [] };
}

/** 节点是否留有需要恢复的事务。 */
export function needsRecovery(snapshot: NodeSnapshot): boolean {
  const status = snapshot.status.data;
  return status !== null && (status.recovery_required || status.pending_transactions.length > 0);
}

export type DeviceVisualStatus = "online" | "warn" | "recovery" | "offline" | "missing";

const DEVICE_LABEL: Record<DeviceVisualStatus, string> = {
  online: "在线", warn: "部分失败", recovery: "需要恢复", offline: "离线", missing: "缺少 acct",
};

/**
 * 侧栏与工作台共用的设备状态：离线 > 需要恢复 > 部分失败 > 在线。
 * 顶层查询失败与 9 项体检里的 `fail` 都算部分失败，两个视图因此永远一致。
 */
export function deviceVisualStatus(snapshot: NodeSnapshot | undefined): {
  status: DeviceVisualStatus;
  label: string;
} {
  const status = visualStatusOf(snapshot);
  const label = snapshot === undefined ? "尚未读取"
    : snapshot.connectivity.state === "ready" || snapshot.connectivity.state === "unreachable"
      ? DEVICE_LABEL[status] : connectivityCopy(snapshot.connectivity.state).label;
  return { status, label };
}

function visualStatusOf(snapshot: NodeSnapshot | undefined): DeviceVisualStatus {
  if (snapshot === undefined || snapshot.connectivity.state === "unreachable") return "offline";
  if (snapshot.connectivity.state === "missing_acct") return "missing";
  if (snapshot.connectivity.state === "acct_error") return "warn";
  if (snapshot.refreshError) return "warn";
  if (needsRecovery(snapshot)) return "recovery";
  if (snapshot.quota.data?.codex_error || snapshot.quota.data?.agy_error) return "warn";
  if ((snapshot.doctor.data?.checks ?? []).some((check) => check.status === "fail")) return "warn";
  return nodeHealth(snapshot).failed.length > 0 ? "warn" : "online";
}

/* ------------------------------ 账号 ------------------------------ */

/**
 * 生效账号：优先读状态查询里的当前账号；状态查询没拿到时退回账号列表里的 `active` 标记。
 * 命令行槽位没有唯一当前值，只有生效的默认槽位，同样只能从账号列表读。
 */
export function currentAliasOf(
  snapshot: NodeSnapshot | undefined,
  provider: AccountProvider,
  scope: SwitchScope | null,
): string | null {
  if (snapshot === undefined) {
    return null;
  }
  if (provider === "agy") {
    if (snapshot.status.ok && snapshot.status.data) return snapshot.status.data.providers.agy.active;
    return accountsFor(snapshot.accounts.data, "agy").find(account => account.active)?.alias ?? null;
  }
  if (scope === "headless-default") {
    return accountsFor(snapshot.accounts.data, "codex")
      .find((account) => account.scope === "headless" && account.active)?.alias ?? null;
  }
  if (snapshot.status.ok && snapshot.status.data) return snapshot.status.data.providers.codex.active;
  return accountsFor(snapshot.accounts.data, "codex")
    .find(account => (account.scope ?? "desktop") === "desktop" && account.active)?.alias ?? null;
}

/** 账号列表形态的数据；动作形态（保存、导入等）返回空数组。 */
export function accountEntries(data: AccountsData | null | undefined): AccountEntry[] {
  if (!data || !isAccountsList(data)) {
    return [];
  }
  return data.accounts;
}

export function accountsFor(
  data: AccountsData | null | undefined,
  provider: AccountProvider,
): AccountEntry[] {
  return accountEntries(data).filter((account) => account.provider === provider);
}

/** 账号动作形态的数据（保存、导入、校验、重命名、移除）；列表形态返回 `null`。 */
export function actionData(data: AccountsData | null | undefined): AccountActionData | null {
  if (!data || isAccountsList(data)) {
    return null;
  }
  return data;
}

/* ------------------------------ 标签 ------------------------------ */

const OS_LABEL: Record<string, string> = { "wsl-windows": "Windows（经 WSL）", windows: "Windows", linux: "Linux", wsl: "WSL", unknown: "未知" };

export function osLabel(os: string | null | undefined): string {
  const text = os?.trim() ?? "";
  if (text === "") return "未知";
  return OS_LABEL[text.toLowerCase()] ?? text;
}
