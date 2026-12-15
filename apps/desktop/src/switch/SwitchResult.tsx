// 抽屉里的预检状态区：加载骨架、人话步骤、阻断原因与可执行的补救动作。
//
// 这里只渲染 `SwitchState`，不自己发请求；「重新检查」「一键恢复」「停止 Codex」都由抽屉注入。

import type { UiError } from "../copy/errorCopy";
import { ROLLBACK_NOTE } from "../copy/glossary";
import type { AccountProvider } from "../lib/types";
import { Button, ErrorBlock, SkeletonGroup } from "../ui";
import type { SwitchState } from "./switchReducer";

/** 阻断时的「停止 Codex 并重检」：只有 Codex 桌面端切号会用到。 */
export type StopCodexAction = { onStop: () => void; busy: boolean };

export type SwitchResultProps = {
  state: SwitchState;
  provider: AccountProvider;
  forceStopExternal: boolean;
  onForceStopExternal: (next: boolean) => void;
  onRecheck: (() => void) | undefined;
  onRecover: () => void;
  recovering: boolean;
  /** 可选：Codex 桌面端被占用时先停进程再重检。 */
  onStopCodex?: () => void;
  stoppingCodex?: boolean;
};

/** 「确认切换」为什么不能点；可以点的时候返回 `undefined`。`busyReason` 是设备被占用时的禁用原因。 */
export function confirmHint(state: SwitchState, busyReason: string | null): string | undefined {
  if (busyReason !== null) {
    return `${busyReason}。`;
  }
  switch (state.s) {
    case "ready":
      return undefined;
    case "checking":
      return "正在检查，等检查完成后再确认。";
    case "stale":
      return "选项或设备变了，正在重新检查。";
    case "blocked":
      return "先处理上面挡住切换的问题。";
    case "error":
    case "timeout":
      return "这次检查没成功，先重新检查。";
    case "confirming":
      return "正在切换，等这一步完成。";
    case "done":
      return "这次切换已经结束，关掉抽屉后再切换一次。";
    case "closed":
      return "抽屉已关闭。";
  }
}

function stateError(state: SwitchState): UiError | undefined {
  if (state.s === "error" || state.s === "timeout") return state.err;
  if (state.s === "blocked" || (state.s === "done" && !state.ok)) return state.err;
  return undefined;
}

function ForceStopControl({ checked, onChange }: { checked: boolean; onChange: (next: boolean) => void }) {
  return (
    <label style={{ display: "flex", alignItems: "center", gap: "var(--sp-2)" }}>
      <input type="checkbox" checked={checked} onChange={(event) => onChange(event.target.checked)} />
      强制停止外部 AGY 进程
    </label>
  );
}

function RecoveryRow({
  err,
  recovering,
  stopCodex,
  onRecover,
  onRecheck,
}: {
  err: UiError;
  recovering: boolean;
  stopCodex: StopCodexAction | null;
  onRecover: () => void;
  onRecheck: (() => void) | undefined;
}) {
  return (
    <ErrorBlock
      title={err.title}
      nextAction={err.nextAction}
      detail={err.detail}
      actions={
        <>
          {err.recoveryKind === "recover" ? (
            <Button variant="secondary" onClick={onRecover} disabled={recovering}>
              {recovering ? "正在恢复…" : "一键恢复"}
            </Button>
          ) : null}
          {stopCodex === null ? null : (
            <Button variant="secondary" onClick={stopCodex.onStop} disabled={stopCodex.busy}>
              {stopCodex.busy ? "正在停止…" : "停止 Codex 并重检"}
            </Button>
          )}
          {onRecheck && <Button variant="secondary" onClick={onRecheck}>
            重新检查
          </Button>}
        </>
      }
    />
  );
}

export function SwitchResult({
  state,
  provider,
  forceStopExternal,
  onForceStopExternal,
  onRecheck,
  onRecover,
  recovering,
  onStopCodex,
  stoppingCodex,
}: SwitchResultProps) {
  if (state.s === "checking") {
    return <SkeletonGroup lines={4} label="正在检查能不能切换" />;
  }

  if (state.s === "confirming") {
    return (
      <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-2)" }}>
        <div className="indeterminate-bar" role="progressbar" aria-label="正在切换账号" />
        <p style={{ color: "var(--ink-secondary)" }}>正在切换账号，请稍候。</p>
      </div>
    );
  }

  if (state.s === "stale") {
    return (
      <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-2)" }}>
        <p className="field-hint">选项或设备变了，正在重新检查…</p>
      </div>
    );
  }

  const err = stateError(state);

  if (state.s === "done") {
    if (state.ok) {
      return (
        <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-3)" }}>
          <strong role="status">切换完成 · {state.result?.target_alias ?? "目标账号"}</strong>
          <p className="field-hint">
            {provider === "agy"
              ? "AGY 默认端凭据已更新。若应用仍显示旧账号，请重新打开应用核对。"
              : state.result?.scope === "headless-default"
                ? "已更改隔离运行槽的默认账号。桌面登录保持原状。"
                : "Codex 桌面和普通命令行已改用此账号。"}
          </p>
        </div>
      );
    }
    return err === undefined ? (
      <p style={{ color: "var(--ink-secondary)" }}>这次切换没有完成。</p>
    ) : (
      <RecoveryRow err={err} recovering={recovering} stopCodex={null} onRecover={onRecover} onRecheck={onRecheck} />
    );
  }

  const needsForceStop = provider === "agy" && err?.recoveryKind === "force_stop_external";
  const stopCodex =
    (state.s === "blocked" || state.s === "error") && err?.recoveryKind === "stop_codex" && onStopCodex !== undefined
      ? { onStop: onStopCodex, busy: stoppingCodex === true }
      : null;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-3)" }}>
      {state.s === "ready" && state.plan.scope !== "headless-default" && state.plan.rollback_available ? (
        <p className="field-hint">{ROLLBACK_NOTE}</p>
      ) : null}
      {needsForceStop ? (
        <ForceStopControl checked={forceStopExternal} onChange={onForceStopExternal} />
      ) : null}
      {err === undefined ? null : (
        <RecoveryRow
          err={err}
          recovering={recovering}
          stopCodex={stopCodex}
          onRecover={onRecover}
          onRecheck={onRecheck}
        />
      )}
    </div>
  );
}
