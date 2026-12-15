// 预检请求层：票据分配、可取消的 30 秒超时、250ms 防抖重跑与设备变更作废。
//
import { useCallback, useEffect, useRef } from "react";

import type { OutcomeContext } from "../copy/errorCopy";
import { mapOutcomeError, mapRuntimeError } from "../copy/errorCopy";
import type { ManagedNode, NodeCallOutcome, SwitchData } from "../lib/types";
import { snapshotStore } from "../state/snapshotStore";
import { useNodeEpoch } from "../state/useNodeEpoch";
import type { SwitchEvent, SwitchState } from "./switchReducer";

export const PREFLIGHT_TIMEOUT_MS = 30_000;
export const PREFLIGHT_DEBOUNCE_MS = 250;

import { latestEndpoint, latestNodeOf } from "./endpoint";
export { latestEndpoint, latestNodeOf, rawEndpoint } from "./endpoint";

/** 发一次 dry-run 预检；`endpoint` 由本模块按最新设备配置算好再传进来。 */
export type PreflightCheck = (endpoint: string) => Promise<NodeCallOutcome<SwitchData>>;

export interface UsePreflightConfig {
  node: ManagedNode;
  /** 每次打开抽屉的唯一标记；同一标记只自动预检一次。 */
  openNonce: number;
  state: SwitchState;
  dispatch: (event: SwitchEvent) => void;
  check: PreflightCheck;
  codexDesktop: boolean;
  enabled: boolean;
  /** 高级选项指纹：变化即视为选项变更，转入 stale 后自动重跑。 */
  optsKey: string;
}

export interface PreflightControls {
  /** 立即预检：首次打开与「重新检查」都走这里。 */
  runPreflight: () => void;
  /** 作废在途请求、取消计时器与待跑的防抖任务（关闭抽屉时）。 */
  cancelPreflight: () => void;
  /** 确认前的同步闸门：票据仍有效、连接地址与设备版本都没变，才允许按这份计划写盘。 */
  isPlanCurrent: (seq: number, expectedEndpoint: string, expectedEpoch: number) => boolean;
}

export function outcomeEvent(
  outcome: NodeCallOutcome<SwitchData>, seq: number, epoch: number, endpoint: string, context: OutcomeContext,
): SwitchEvent {
  if (outcome.ok && outcome.data !== null) return { t: "PREFLIGHT_OK", seq, epoch, endpoint, plan: outcome.data };
  const err = mapOutcomeError(outcome, context);
  return outcome.data === null
    ? { t: "PREFLIGHT_FAIL", seq, err }
    : { t: "PREFLIGHT_BLOCKED", seq, epoch, endpoint, plan: outcome.data, err };
}

export function usePreflight({
  node, openNonce, state, dispatch, check, optsKey, codexDesktop, enabled,
}: UsePreflightConfig): PreflightControls {
  const nodeId = node.id;
  const epoch = useNodeEpoch(nodeId);
  /** 单调递增的票据计数器（作废不回退）+ 当前有效票据（`0` 表示已作废）。 */
  const counterRef = useRef(0);
  const activeSeqRef = useRef(0);
  const timeoutRef = useRef<number | null>(null);
  const debounceRef = useRef<number | null>(null);
  const checkRef = useRef(check);
  const targetRef = useRef(node.target);
  const epochRef = useRef(epoch);
  const optsRef = useRef(optsKey);
  const checkedOptions = useRef("");
  const startedRef = useRef<number | null>(null);
  const mountedRef = useRef(false);

  useEffect(() => {
    checkRef.current = check;
    targetRef.current = node.target;
  }, [check, node.target]);

  const clearTimer = useCallback((ref: { current: number | null }) => {
    if (ref.current !== null) {
      clearTimeout(ref.current);
      ref.current = null;
    }
  }, []);

  const runPreflight = useCallback(() => {
    if (!enabled) return;
    clearTimer(debounceRef);
    clearTimer(timeoutRef);
    const seq = ++counterRef.current;
    activeSeqRef.current = seq;
    const startedEpoch = snapshotStore.getNodeEpoch(nodeId);
    checkedOptions.current = optsKey;
    const endpoint = latestEndpoint(nodeId, targetRef.current);
    dispatch({ t: "OPEN", seq, epoch: startedEpoch });

    // 超时计时器认自己的 id：被新一轮接管时直接退出，不碰别人的计时器。
    const timer = window.setTimeout(() => {
      if (timeoutRef.current !== timer) return;
      timeoutRef.current = null;
      // 超时即退役票据：之后才到的 IPC 回应再也拿不回控制权，不会复活 `ready`。
      if (activeSeqRef.current === seq) activeSeqRef.current = 0;
      dispatch({ t: "TIMEOUT", seq });
    }, PREFLIGHT_TIMEOUT_MS);
    timeoutRef.current = timer;

    // 收口只认仍有效的票据：迟到的响应连计时器都不碰，免得清掉新一轮的超时。
    const settle = (event: SwitchEvent) => {
      if (seq !== activeSeqRef.current || startedEpoch !== snapshotStore.getNodeEpoch(nodeId)) return;
      clearTimer(timeoutRef);
      dispatch(event);
    };
    checkRef.current(endpoint).then(
      (outcome) => settle(outcomeEvent(outcome, seq, startedEpoch, endpoint, { codexDesktop })),
      (error: unknown) => settle({ t: "PREFLIGHT_FAIL", seq, err: mapRuntimeError(error) }),
    );
  }, [clearTimer, codexDesktop, dispatch, enabled, nodeId, optsKey]);

  /** 作废在途票据：之后到达的响应与超时都不再落状态。 */
  const invalidate = useCallback(() => {
    activeSeqRef.current = 0;
    clearTimer(timeoutRef);
  }, [clearTimer]);

  const cancelPreflight = useCallback(() => {
    invalidate();
    clearTimer(debounceRef);
  }, [invalidate, clearTimer]);

  // 同步判定，不经 React：点「确认」的那一刻就能拒绝已经过期的计划。
  const isPlanCurrent = useCallback(
    (seq: number, expectedEndpoint: string, expectedEpoch: number): boolean =>
      enabled && !!latestNodeOf(nodeId) && checkedOptions.current === optsKey && activeSeqRef.current === seq &&
      latestEndpoint(nodeId, targetRef.current) === expectedEndpoint &&
      snapshotStore.getNodeEpoch(nodeId) === expectedEpoch,
    [nodeId, enabled, optsKey],
  );

  // 设备快照变了：旧票据立刻作废，再走 stale → 防抖重跑。
  useEffect(() => {
    if (epoch === epochRef.current) return;
    epochRef.current = epoch;
    invalidate();
    dispatch({ t: "NODE_CHANGED", epoch });
  }, [epoch, invalidate, dispatch]);

  // 高级选项变了：同样是「先作废再重跑」，避免展示旧计划误导确认。
  useEffect(() => {
    if (optsKey === optsRef.current) return;
    optsRef.current = optsKey;
    invalidate();
    dispatch({ t: "PATCH_OPTS", epoch: epochRef.current });
  }, [optsKey, invalidate, dispatch]);

  // stale 是唯一的重跑信号：选项变更与设备变更都会先落到这里。
  useEffect(() => {
    if (state.s !== "stale") return;
    clearTimer(debounceRef);
    debounceRef.current = window.setTimeout(() => {
      debounceRef.current = null;
      runPreflight();
    }, PREFLIGHT_DEBOUNCE_MS);
    return () => clearTimer(debounceRef);
  }, [state.s, epoch, optsKey, clearTimer, runPreflight]);

  // 首次预检：按 openNonce 去重，StrictMode 的双次 effect 不会发两次请求。
  useEffect(() => {
    if (!enabled || startedRef.current === openNonce) return;
    startedRef.current = openNonce;
    runPreflight();
  }, [enabled, openNonce, runPreflight]);

  // 卸载收尾：StrictMode 会在同一轮里卸载再挂载，延后一拍确认是真卸载才作废请求，
  // 否则首次预检会被自己的清理动作掐掉，界面永远停在「正在检查」。
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      queueMicrotask(() => {
        if (mountedRef.current) return;
        invalidate();
        clearTimer(debounceRef);
      });
    };
  }, [invalidate, clearTimer]);

  return { runPreflight, cancelPreflight, isPlanCurrent };
}
