import { useSourceOwners } from "./useSourceOwners";
import { useCallback, useEffect, useReducer, useRef, useState } from "react";

import type { UiError } from "../copy/errorCopy";
import { mapOutcomeError, mapRuntimeError } from "../copy/errorCopy";
import { ImpactNote } from "./ImpactNote";
import { endpointLabel } from "../copy/glossary";
import { recoverNode, switchAgy, switchCodex } from "../lib/api";
import type { NodeCallOutcome, StateBackend, SwitchData } from "../lib/types";
import { snapshotStore } from "../state/snapshotStore";
import { useNodeEpoch } from "../state/useNodeEpoch";
import { useNodeLock } from "../state/useNodeLock";
import { Button, Dialog, ErrorBlock, reasonProps } from "../ui";
import { OpenCodexAfterSwitch } from "./OpenCodexAfterSwitch";
import { DesktopResume, resumeTurn, type InterruptedTurn } from "./DesktopResume";
import { ChangeCompare } from "./ChangeCompare";
import { SwitchAdvancedOptions } from "./SwitchAdvancedOptions";
import { stopCodexForPreflight } from "./stopCodexForPreflight";
import { confirmHint, SwitchResult } from "./SwitchResult";
import { canClose, initialSwitchState, switchReducer, type SwitchEvent } from "./switchReducer";
import { usePreflight } from "./usePreflight";

import type { SwitchDrawerProps } from "./drawerTypes";
export type { SwitchDrawerProps } from "./drawerTypes";

export function SwitchDrawer({
  node, provider, scope, alias, currentAlias, quota, targetAccount, openNonce, onClose, onSwitched,
}: SwitchDrawerProps) {
  const epoch = useNodeEpoch(node.id);
  const [state, dispatch] = useReducer(switchReducer, epoch, initialSwitchState);
  const confirmedEndpoint = useRef("");
  const [previousAlias, setPreviousAlias] = useState<string | null>(null);
  /** 切号成功后锁住本次确认过的目标，避免收尾刷新把成功界面上的目标名字顶掉。 */
  const [confirmedAlias, setConfirmedAlias] = useState<string | null>(null);
  const resolvedAlias = targetAccount && currentAlias !== alias ? alias : "";
  const effectiveAlias = confirmedAlias ?? resolvedAlias;
  const [sourceOwner, setSourceOwner] = useState("");
  const [stateBackend, setStateBackend] = useState<StateBackend | "">("");
  const [forceStopExternal, setForceStopExternal] = useState(false);
  const [recovering, setRecovering] = useState(false);
  const [drawerFailure, setDrawerFailure] = useState<{ err: UiError; retry: () => void } | null>(null);
  const [stoppingCodex, setStoppingCodex] = useState(false);
  const preflightAttempt = useRef({ seq: 0, endpoint: "" });
  const codexDesktop = provider === "codex" && scope === "desktop";
  const lock = useNodeLock(node.id);
  const [resume, setResume] = useState<{ seq: number; turn: InterruptedTurn | null } | null>(null);
  const [resumeResult, setResumeResult] = useState("");
  const offerResume = codexDesktop && node.target.kind === "local";
  const resumeChoice = offerResume && state.s === "ready" && resume?.seq === state.seq ? resume : null;
  const mountedRef = useRef(true);
  const closedRef = useRef(false);
  useEffect(() => { mountedRef.current = true; return () => { mountedRef.current = false; }; }, []);

  const { sources, message, reload } = useSourceOwners(codexDesktop, node.id, epoch, stateBackend);
  const buildRequest = useCallback(
    (dryRun: boolean, endpoint: string): Promise<NodeCallOutcome<SwitchData>> => {
      if (provider === "agy") {
        return switchAgy({ node_id: node.id, alias: effectiveAlias, force_stop_external: forceStopExternal, dry_run: dryRun, expected_endpoint: endpoint });
      }
      const owner = sourceOwner.trim();
      return switchCodex({ node_id: node.id, alias: effectiveAlias, scope, source_owner: owner === "" ? null : owner,
        state_backend: scope === "headless-default" || stateBackend === "" ? null : stateBackend,
        dry_run: dryRun, expected_endpoint: endpoint });
    },
    [provider, node.id, effectiveAlias, scope, forceStopExternal, sourceOwner, stateBackend],
  );

  const dispatchPreflight = useCallback((event: SwitchEvent) => {
    if (event.t === "OPEN") preflightAttempt.current = { seq: event.seq, endpoint: "" }; dispatch(event);
  }, []);
  const check = useCallback((endpoint: string) => {
    preflightAttempt.current.endpoint = endpoint;
    return buildRequest(true, endpoint).then(outcome => {
      const plan = outcome.data;
      if (plan && (!plan.dry_run || plan.target_alias !== effectiveAlias || plan.provider !== provider || plan.scope !== scope)) {
        throw new Error("检查结果与本次切换目标不一致，请重新检查。");
      }
      return outcome;
    });
  }, [buildRequest, effectiveAlias, provider, scope]);
  const preflight = usePreflight({
    node, openNonce, state, dispatch: dispatchPreflight, check, codexDesktop,
    enabled: resolvedAlias !== "",
    optsKey: JSON.stringify([node.id, provider, scope, effectiveAlias, sourceOwner.trim(), stateBackend, forceStopExternal]),
  });

  const handleConfirm = async () => {
    if (state.s !== "ready" || effectiveAlias === "" || (resumeChoice && !resumeChoice.turn)) return;
    // 点击这一刻同步复核：票据、连接地址或设备版本变了就别写盘，退回 stale 让防抖重跑。
    if (!preflight.isPlanCurrent(state.seq, state.endpoint, state.epoch)) { dispatch({ t: "NODE_CHANGED", epoch }); return; }
    const { seq, endpoint } = state;
    setPreviousAlias(currentAlias);
    setConfirmedAlias(effectiveAlias);
    confirmedEndpoint.current = endpoint;
    const label = node.name + " · " + (provider === "agy" ? "AGY " : "Codex ") + effectiveAlias;
    const fail = (err: UiError) => {
      setConfirmedAlias(null);
      dispatch({ t: "CONFIRM_FAIL", seq, err });
      snapshotStore.setBackgroundNotice({ tone: "warn", text: label + " 切换未完成。" + err.title + "。" + err.nextAction });
    };
    dispatch({ t: "CONFIRM", seq });
    // 写盘用这份计划检查过的地址；失败也可能刚落下一条待确认事务，收尾照常刷新。
    try {
      const outcome = await lock.runWithLock("执行账号切换", async () => {
        const result = await buildRequest(false, endpoint);
        if (result.ok && result.data) {
          if (result.data.dry_run || result.data.target_alias !== effectiveAlias ||
              result.data.provider !== provider || result.data.scope !== scope) throw new Error("切换结果与目标不一致，请刷新设备后确认。");
          if (resumeChoice?.turn) setResumeResult(await resumeTurn(node, effectiveAlias, resumeChoice.turn));
        }
        return result;
      });
      if (!outcome.ok || outcome.data === null) {
        fail(mapOutcomeError(outcome, { codexDesktop }));
      } else {
        dispatch({ t: "CONFIRM_OK", seq, result: outcome.data });
        snapshotStore.setBackgroundNotice({ tone: "ok", text: label + " 切换完成。" });
      }
    } catch (error) {
      fail(mapRuntimeError(error, "未能确认切换结果"));
    } finally { onSwitched(node.id); }
  };

  /** 用户可能在操作途中关掉抽屉：只有界面写入按挂载与关闭状态判断。 */
  const alive = () => mountedRef.current && !closedRef.current;

  const handleRecover = async () => {
    setRecovering(true);
    setDrawerFailure(null);
    let problem: UiError | null = null;
    try {
      const outcome = await lock.runWithLock("恢复账号文件", () => recoverNode(node.id, provider));
      problem = outcome.ok && outcome.data?.recovered !== false ? null : mapOutcomeError(outcome);
    } catch (error) {
      problem = mapRuntimeError(error);
    } finally {
      // 设备读数与操作记录照样收口，界面写入按挂载判断。
      snapshotStore.bumpOperationsVersion();
    }
    const result = await snapshotStore.refreshNodeState(node.id);
    if (!alive()) return;
    setRecovering(false);
    if (problem) setDrawerFailure({ err: problem, retry: () => void handleRecover() });
    else {
      if (result.kind === "failed") setDrawerFailure({ err: mapRuntimeError(result.error), retry: () => void snapshotStore.refreshNodeState(node.id) });
      else if (state.s === "done" && result.kind === "updated") preflight.runPreflight();
    }
  };

  const handleStopCodex = async (expectedEndpoint: string) => {
    setStoppingCodex(true);
    setDrawerFailure(null);
    const problem = await stopCodexForPreflight(node.id, expectedEndpoint, lock.runWithLock);
    snapshotStore.bumpOperationsVersion();
    if (problem === null) await snapshotStore.refreshNodeState(node.id);
    if (!alive()) return;
    setStoppingCodex(false);
    if (problem) setDrawerFailure({ err: problem, retry: () => void handleStopCodex(expectedEndpoint) });
  };

  const handleClose = () => {
    if (!canClose(state)) return;
    closedRef.current = true;
    preflight.cancelPreflight();
    dispatch({ t: "CLOSE" });
    onClose();
  };

  const closing = canClose(state);
  const hint = resumeChoice && !resumeChoice.turn ? "请选择要接续的轮次，或取消接续" : effectiveAlias === "" ? "没有可切换的备选账号" : confirmHint(state, lock.busyReason);
  const stopEndpoint = state.s === "blocked" ? state.endpoint
    : state.s === "error" && state.seq === preflightAttempt.current.seq ? preflightAttempt.current.endpoint : "";

  return (
    <Dialog className="switch-dialog" width="md"
      title={provider === "agy" ? "切换 AGY 账号" : scope === "headless-default" ? "更改默认隔离槽" : "切换 Codex 共用登录"}
      canClose={closing}
      onClose={handleClose}
      footer={<>
        <Button variant="secondary" onClick={handleClose} {...reasonProps(closing ? null : "正在切换，等这一步完成")}>{state.s === "done" ? "关闭" : "取消"}</Button>
        {state.s !== "done" && <Button variant="primary" onClick={() => void handleConfirm()} {...reasonProps(hint)}>{state.s === "confirming" ? "切换中…" : resumeChoice ? "切换并接续" : "确认切换"}</Button>}
      </>}
    >
      <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-4)" }}>
        <p className="switch-device">{node.name}{node.target.kind !== "local" && node.name !== endpointLabel(node.target) ? " · " + endpointLabel(node.target) : ""}</p>
        <ChangeCompare provider={provider} scope={scope} currentAlias={confirmedAlias !== null ? previousAlias : currentAlias}
          targetAlias={alias} confirmed={confirmedAlias !== null} quota={quota} targetAccount={targetAccount} />
        {state.s !== "done" && effectiveAlias !== "" && <ImpactNote provider={provider} scope={scope} alias={effectiveAlias} />}
        {!effectiveAlias && (
          <p className="field-hint">原目标 {alias} 已不在候选列表中，请返回账号列表核对。</p>
        )}
        {effectiveAlias === "" && state.s !== "done" ? null : (
          <div aria-live="polite" aria-busy={state.s === "checking" || state.s === "stale"}>
            <SwitchResult state={state} provider={provider} forceStopExternal={forceStopExternal}
              onForceStopExternal={setForceStopExternal} onRecheck={resolvedAlias ? preflight.runPreflight : undefined}
              onRecover={handleRecover} recovering={recovering}
              {...(codexDesktop && stopEndpoint !== ""
                ? { onStopCodex: () => void handleStopCodex(stopEndpoint), stoppingCodex } : {})} />
          </div>
        )}
        {offerResume && state.s === "ready" && effectiveAlias && (
          <DesktopResume key={state.seq} node={node} target={effectiveAlias} enabled={!!resumeChoice}
            selection={resumeChoice?.turn ?? null}
            onSelect={(turn, enabled) => setResume(enabled ? { seq: state.seq, turn } : null)} />
        )}
        {state.s === "done" && state.ok && resumeResult && <p role="status">{resumeResult}</p>}
        {state.s === "done" && state.ok && codexDesktop && confirmedAlias !== null && (
          <OpenCodexAfterSwitch node={node} endpoint={confirmedEndpoint.current} alias={confirmedAlias} />
        )}
        {drawerFailure === null ? null : (
          <ErrorBlock title={drawerFailure.err.title} nextAction={drawerFailure.err.nextAction} detail={drawerFailure.err.detail}
            actions={<Button variant="secondary" onClick={drawerFailure.retry}>再试一次</Button>} />
        )}
        {state.s !== "confirming" && state.s !== "done" && codexDesktop && <>
        {message && <div className="field-hint" role="status">{message}
          {message.includes("重试") && <Button size="sm" onClick={reload}>重试读取</Button>}</div>}
        <SwitchAdvancedOptions provider={provider} scope={scope} sourceOwner={sourceOwner} stateBackend={stateBackend}
          forceStopExternal={forceStopExternal} sources={sources} onSourceOwner={setSourceOwner}
          onStateBackend={value => { setStateBackend(value); setSourceOwner(""); }} onForceStopExternal={setForceStopExternal} />
        </>}
      </div>
    </Dialog>
  );
}
