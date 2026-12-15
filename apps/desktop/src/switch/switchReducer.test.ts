import { describe, expect, it } from "vitest";

import type { UiError } from "../copy/errorCopy";
import type { SwitchData } from "../lib/types";
import {
  canClose,
  initialSwitchState,
  planOf,
  switchReducer,
  TIMEOUT_ERROR,
} from "./switchReducer";
import type { SwitchEvent, SwitchState } from "./switchReducer";

const PLAN: SwitchData = {
  dry_run: true,
  provider: "codex",
  target_alias: "work",
  scope: "desktop",
  state_backend: "sqlite",
  actions: ["Update desktop workspace state"],
  rollback_available: false,
};

const PLAN_B: SwitchData = { ...PLAN, target_alias: "home" };
const FAIL: UiError = { title: "操作没有完成", nextAction: "重试一次。", detail: "boom" };
/** 预检时实际检查的连接地址：`ready` 要把它一起记住。 */
const ENDPOINT = "ssh://me@build-box";

function checking(seq: number, epoch: number): SwitchState {
  return { s: "checking", seq, epoch };
}
function ready(seq: number, epoch: number, endpoint = ENDPOINT): SwitchState {
  return { s: "ready", seq, epoch, endpoint, plan: PLAN };
}
function confirming(seq: number): SwitchState {
  return { s: "confirming", seq };
}
function ok(seq: number, epoch: number, endpoint = ENDPOINT, plan = PLAN): SwitchEvent {
  return { t: "PREFLIGHT_OK", seq, epoch, endpoint, plan };
}
function blocked(seq: number, epoch: number, endpoint = ENDPOINT, plan = PLAN): SwitchEvent {
  return { t: "PREFLIGHT_BLOCKED", seq, epoch, endpoint, plan, err: FAIL };
}

describe("switchReducer", () => {
  it("OPEN 进入 checking 并绑定新序号", () => {
    expect(switchReducer(initialSwitchState(3), { t: "OPEN", seq: 1, epoch: 3 })).toEqual(
      checking(1, 3),
    );
  });

  it("PREFLIGHT_OK 进入 ready 并记住检查过的地址，PREFLIGHT_BLOCKED 同样带报错", () => {
    expect(switchReducer(checking(1, 3), ok(1, 3))).toEqual(ready(1, 3));
    // 地址原样落进状态：确认时按这份地址写盘，绝不临时重算。
    expect(switchReducer(checking(1, 3), ok(1, 3, "local"))).toEqual({
      s: "ready",
      seq: 1,
      epoch: 3,
      endpoint: "local",
      plan: PLAN,
    });
    expect(switchReducer(checking(1, 3), blocked(1, 3))).toEqual({
      s: "blocked",
      seq: 1,
      epoch: 3,
      endpoint: ENDPOINT,
      plan: PLAN,
      err: FAIL,
    });
  });

  it("PREFLIGHT_FAIL 进入 error，TIMEOUT 进入 timeout 并带统一报错", () => {
    expect(switchReducer(checking(1, 3), { t: "PREFLIGHT_FAIL", seq: 1, err: FAIL })).toEqual({
      s: "error",
      seq: 1,
      err: FAIL,
    });
    expect(switchReducer(checking(1, 3), { t: "TIMEOUT", seq: 1 })).toEqual({
      s: "timeout",
      seq: 1,
      err: TIMEOUT_ERROR,
    });
  });

  it("序号不匹配的预检结果一律丢弃", () => {
    const state = ready(2, 3);
    expect(switchReducer(state, ok(1, 3, ENDPOINT, PLAN_B))).toBe(state);
    expect(switchReducer(state, { t: "TIMEOUT", seq: 1 })).toBe(state);
    expect(
      switchReducer({ s: "error", seq: 2, err: FAIL }, { t: "PREFLIGHT_FAIL", seq: 1, err: FAIL }),
    ).toEqual({ s: "error", seq: 2, err: FAIL });
  });

  it("NODE_CHANGED 与 PATCH_OPTS 从 ready/blocked 转入 stale 并保留旧计划", () => {
    const stale: SwitchState = { s: "stale", epoch: 4, previousPlan: PLAN };
    expect(switchReducer(ready(1, 3), { t: "NODE_CHANGED", epoch: 4 })).toEqual(stale);
    expect(
      switchReducer(
        { s: "blocked", seq: 1, epoch: 3, endpoint: ENDPOINT, plan: PLAN, err: FAIL },
        { t: "PATCH_OPTS", epoch: 3 },
      ),
    ).toEqual({ s: "stale", epoch: 3, previousPlan: PLAN });
    expect(planOf(stale)).toEqual(PLAN);
  });

  it("checking / error 转 stale 时没有旧计划，stale 再变更只更新 epoch", () => {
    expect(switchReducer(checking(1, 3), { t: "PATCH_OPTS", epoch: 3 })).toEqual({
      s: "stale",
      epoch: 3,
    });
    const stale: SwitchState = { s: "stale", epoch: 3, previousPlan: PLAN };
    expect(switchReducer(stale, { t: "NODE_CHANGED", epoch: 5 })).toEqual({
      s: "stale",
      epoch: 5,
      previousPlan: PLAN,
    });
  });

  it("stale 里到达的旧预检结果一律丢弃，不会把界面恢复成 ready", () => {
    const stale: SwitchState = { s: "stale", epoch: 4, previousPlan: PLAN };
    // 选项或设备已经变了：旧票据在防抖窗口里回来，绝不能复活成可确认的 ready。
    expect(switchReducer(stale, ok(2, 4, ENDPOINT, PLAN_B))).toBe(stale);
    expect(switchReducer(stale, blocked(2, 4, ENDPOINT, PLAN_B))).toBe(stale);
    expect(switchReducer(stale, { t: "PREFLIGHT_FAIL", seq: 2, err: FAIL })).toBe(stale);
    expect(switchReducer(stale, { t: "TIMEOUT", seq: 2 })).toBe(stale);
    expect(planOf(stale)).toEqual(PLAN);
  });

  it("timeout 之后迟到的预检结果一律丢弃：超时即作废，绝不复活成 ready", () => {
    const timedOut: SwitchState = { s: "timeout", seq: 2, err: TIMEOUT_ERROR };
    // 30 秒后票据已经退役：同一序号的迟到回应哪怕成功，也不能让界面重新可确认。
    expect(switchReducer(timedOut, ok(2, 4))).toBe(timedOut);
    expect(switchReducer(timedOut, blocked(2, 4))).toBe(timedOut);
    expect(switchReducer(timedOut, { t: "PREFLIGHT_FAIL", seq: 2, err: FAIL })).toBe(timedOut);
    expect(switchReducer(timedOut, { t: "TIMEOUT", seq: 2 })).toBe(timedOut);
    // 「重新检查」先分配新票据再收结果，这条路仍然通。
    const rechecked = switchReducer(timedOut, { t: "OPEN", seq: 3, epoch: 4 });
    expect(switchReducer(rechecked, ok(3, 4))).toEqual(ready(3, 4));
  });

  it("confirming 对 NODE_CHANGED、CLOSE 与预检结果免疫", () => {
    const state = confirming(7);
    expect(switchReducer(state, { t: "NODE_CHANGED", epoch: 9 })).toBe(state);
    expect(switchReducer(state, { t: "CLOSE" })).toBe(state);
    expect(switchReducer(state, { t: "PATCH_OPTS", epoch: 9 })).toBe(state);
    expect(switchReducer(state, ok(7, 9))).toBe(state);
    expect(canClose(state)).toBe(false);
  });

  it("CONFIRM_OK / CONFIRM_FAIL 只在 confirming 且序号匹配时生效", () => {
    expect(switchReducer(ready(3, 1), { t: "CONFIRM", seq: 3 })).toEqual(confirming(3));
    expect(switchReducer(confirming(3), { t: "CONFIRM_OK", seq: 3, result: PLAN })).toEqual({
      s: "done",
      ok: true,
      result: PLAN,
    });
    expect(switchReducer(confirming(3), { t: "CONFIRM_FAIL", seq: 3, err: FAIL })).toEqual({
      s: "done",
      ok: false,
      err: FAIL,
    });
    const state = confirming(3);
    expect(switchReducer(state, { t: "CONFIRM_OK", seq: 2, result: PLAN })).toBe(state);
    expect(switchReducer(state, { t: "CONFIRM_FAIL", seq: 4, err: FAIL })).toBe(state);
    expect(switchReducer(ready(3, 1), { t: "CONFIRM_OK", seq: 3, result: PLAN })).toEqual(
      ready(3, 1),
    );
  });

  it("done 是终态：CLOSE 关闭，NODE_CHANGED 不再改状态", () => {
    const done: SwitchState = { s: "done", ok: true, result: PLAN };
    expect(switchReducer(done, { t: "NODE_CHANGED", epoch: 9 })).toBe(done);
    expect(switchReducer(done, { t: "CLOSE" })).toEqual({ s: "closed" });
    expect(switchReducer({ s: "closed" }, { t: "OPEN", seq: 1, epoch: 1 })).toEqual({
      s: "closed",
    });
  });

  it("除 confirming 外的状态都允许关闭", () => {
    const open: SwitchState[] = [
      checking(1, 0),
      ready(1, 0),
      { s: "blocked", seq: 1, epoch: 0, endpoint: ENDPOINT, plan: PLAN },
      { s: "error", seq: 1, err: FAIL },
      { s: "timeout", seq: 1, err: TIMEOUT_ERROR },
      { s: "stale", epoch: 0 },
      { s: "done", ok: false, err: FAIL },
    ];
    for (const state of open) {
      expect(canClose(state)).toBe(true);
      expect(switchReducer(state, { t: "CLOSE" })).toEqual({ s: "closed" });
    }
  });
});

it("requires the checked epoch and a ready ticket for confirmation", () => {
  const start = checking(8, 4);
  expect(switchReducer(start, ok(8, 3))).toBe(start);
  expect(switchReducer(start, { t: "CONFIRM", seq: 8 })).toBe(start);
  const valid = ready(8, 4);
  expect(switchReducer(valid, { t: "CONFIRM", seq: 9 })).toBe(valid);
  expect(switchReducer(valid, { t: "TIMEOUT", seq: 8 })).toBe(valid);
});
