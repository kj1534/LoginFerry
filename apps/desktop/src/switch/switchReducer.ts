// 切号抽屉的状态机（对照 docs/desktop-ui-design.md 第 3.2 节）。
//
// 三条硬规则：
//   1. `confirming`（真正写盘期间）对 `NODE_CHANGED` / `CLOSE` 免疫，抽屉不可关闭；
//   2. 预检结果与超时只在 `seq` 匹配时生效，迟到的旧响应一律静默丢弃；
//   3. 选项或设备变了先进 `stale` 并保留旧计划，避免界面闪一下再回来；
//   4. `stale` 与 `timeout` 里没有有效票据：只有 `OPEN` 分配的新序号才能写回结果，
//      防抖期间与超时之后到达的旧响应永远不会把界面恢复成 `ready`；
//   5. `ready` / `blocked` 记住这次检查用的 `endpoint`，展示的计划与写盘地址永久绑定。

import type { UiError } from "../copy/errorCopy";
import type { SwitchData } from "../lib/types";

export type SwitchState =
  | { s: "checking"; seq: number; epoch: number }
  | {
      s: "ready" | "blocked";
      seq: number;
      epoch: number;
      /** 这份计划实际检查的连接地址，确认时按它写盘。 */
      endpoint: string;
      plan: SwitchData;
      err?: UiError;
    }
  | { s: "error" | "timeout"; seq: number; err: UiError }
  | { s: "stale"; epoch: number; previousPlan?: SwitchData }
  | { s: "confirming"; seq: number }
  | { s: "done"; ok: boolean; result?: SwitchData; err?: UiError }
  /** `CLOSE` 之后的终态：在途 `seq` 已作废，抽屉随即卸载。 */
  | { s: "closed" };

export type SwitchEvent =
  | { t: "OPEN"; seq: number; epoch: number }
  | { t: "PATCH_OPTS"; epoch: number }
  | { t: "PREFLIGHT_OK"; seq: number; epoch: number; endpoint: string; plan: SwitchData }
  | {
      t: "PREFLIGHT_BLOCKED";
      seq: number;
      epoch: number;
      endpoint: string;
      plan: SwitchData;
      err: UiError;
    }
  | { t: "PREFLIGHT_FAIL"; seq: number; err: UiError }
  | { t: "TIMEOUT"; seq: number }
  | { t: "NODE_CHANGED"; epoch: number }
  | { t: "CONFIRM"; seq: number }
  | { t: "CONFIRM_OK"; seq: number; result: SwitchData }
  | { t: "CONFIRM_FAIL"; seq: number; err: UiError }
  | { t: "CLOSE" };

/** 30 秒没等到回应时的统一人话报错。 */
export const TIMEOUT_ERROR: UiError = {
  title: "这次检查超时了",
  nextAction: "重新检查一次；设备正忙的话，等它闲下来再试。",
  recoveryKind: "retry",
  detail: "30 秒内没有等到这台设备回应。",
};

/** 抽屉打开时的初始态：`seq` 从 0 起，真正的预检由 `OPEN` 分配新序号。 */
export function initialSwitchState(epoch: number): SwitchState {
  return { s: "checking", seq: 0, epoch };
}

/** 只有写盘期间禁止关闭；其余状态都可以按 Esc、点遮罩或「取消」。 */
export function canClose(state: SwitchState): boolean {
  return state.s !== "confirming";
}

/** 状态里已知的预检计划；`stale` 靠它保留旧结果防闪烁。 */
export function planOf(state: SwitchState): SwitchData | undefined {
  switch (state.s) {
    case "ready":
    case "blocked":
      return state.plan;
    case "stale":
      return state.previousPlan;
    case "done":
      return state.result;
    default:
      return undefined;
  }
}

/** 当前绑定的请求序号；`stale` 没有票据（返回 `null`），由下面的分支单独拒绝。 */
function seqOf(state: SwitchState): number | null {
  switch (state.s) {
    case "checking":
    case "ready":
    case "blocked":
    case "error":
    case "timeout":
    case "confirming":
      return state.seq;
    default:
      return null;
  }
}

function toStale(state: SwitchState, epoch: number): SwitchState {
  const previousPlan = planOf(state);
  return previousPlan === undefined ? { s: "stale", epoch } : { s: "stale", epoch, previousPlan };
}

export function switchReducer(state: SwitchState, event: SwitchEvent): SwitchState {
  if (state.s === "confirming") {
    if (event.t === "CONFIRM_OK" && event.seq === state.seq) {
      return { s: "done", ok: true, result: event.result };
    }
    if (event.t === "CONFIRM_FAIL" && event.seq === state.seq) {
      return { s: "done", ok: false, err: event.err };
    }
    return state;
  }
  if (state.s === "closed") {
    return state;
  }

  switch (event.t) {
    case "OPEN":
      return { s: "checking", seq: event.seq, epoch: event.epoch };
    case "CONFIRM":
      return state.s === "ready" && state.seq === event.seq ? { s: "confirming", seq: event.seq } : state;
    case "CLOSE":
      return { s: "closed" };
    case "PATCH_OPTS":
    case "NODE_CHANGED":
      return state.s === "done" ? state : toStale(state, event.epoch);
    default:
      break;
  }

  if (state.s === "done") {
    return state;
  }
  // `stale` 表示旧票据已作废、新预检还在防抖里排队；`timeout` 的票据在超时那一刻
  // 就已退役。这两个状态下到达的预检结果 / 超时都属于上一轮，写入就等于用旧计划
  // 覆盖待跑的新检查，或者让迟到的 IPC 回应把界面复活成 `ready`。
  if (state.s === "stale" || state.s === "timeout") {
    return state;
  }
  if (state.s !== "checking" || ("epoch" in event && event.epoch !== state.epoch)) return state;
  const current = seqOf(state);
  if (current !== null && current !== event.seq) {
    return state;
  }
  switch (event.t) {
    case "PREFLIGHT_OK":
      return {
        s: "ready",
        seq: event.seq,
        epoch: event.epoch,
        endpoint: event.endpoint,
        plan: event.plan,
      };
    case "PREFLIGHT_BLOCKED":
      return {
        s: "blocked",
        seq: event.seq,
        epoch: event.epoch,
        endpoint: event.endpoint,
        plan: event.plan,
        err: event.err,
      };
    case "PREFLIGHT_FAIL":
      return { s: "error", seq: event.seq, err: event.err };
    case "TIMEOUT":
      return { s: "timeout", seq: event.seq, err: TIMEOUT_ERROR };
    default:
      return state;
  }
}
