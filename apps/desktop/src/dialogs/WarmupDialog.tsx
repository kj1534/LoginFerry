// 预热弹窗：给 Codex 隔离运行槽批量刷新额度。
//
// 一次调用只返回整批结果，因此进行中只展示不确定进度；关掉弹窗不会中断后台批次，
// 结果仍会落到运维栏与操作记录里。

import { useEffect, useRef, useState } from "react";

import type { UiError } from "../copy/errorCopy";
import { mapOutcomeError, mapRuntimeError } from "../copy/errorCopy";
import { warmupCodex } from "../lib/api";
import { formatPercent } from "../lib/format";
import type { ManagedNode, WarmupResult } from "../lib/types";
import { snapshotStore } from "../state/snapshotStore";
import { useNodeLock } from "../state/useNodeLock";
import { Button, Dialog, ErrorBlock, reasonProps } from "../ui";
import { WarmupScheduleSection } from "./WarmupScheduleSection";

export type WarmupDialogProps = {
  node: ManagedNode;
  disabledReason: string | null;
  /** 这台设备上的 Codex 隔离运行槽别名。 */
  slots: readonly string[];
  onClose: () => void;
  /** 整批返回后调用，用于刷新设备与操作记录。 */
  onFinished?: (nodeId: string) => void;
};

function windowsText(result: WarmupResult): string {
  const five = result.windows["5h"]?.remaining_pct ?? null;
  const week = result.windows["7d"]?.remaining_pct ?? null;
  return `5 小时剩 ${formatPercent(five)} · 7 天剩 ${formatPercent(week)}`;
}

/** 关掉弹窗后的逐账号结果：运维栏里直接能看到每个账号的读数或失败原因。 */
type NoticeItem = { label: string; ok: boolean; detail: string };
function noticeItems(results: readonly WarmupResult[]): NoticeItem[] {
  return results.map((result) => ({
    label: result.alias,
    ok: result.error === null,
    detail: result.error === null ? windowsText(result) : result.error.message,
  }));
}

export function WarmupDialog({ node, slots, disabledReason, onClose, onFinished }: WarmupDialogProps) {
  const [chosen, setSelected] = useState<string[]>([...slots]);
  const selected = chosen.filter(alias => slots.includes(alias));
  const [running, setRunning] = useState(false);
  const [results, setResults] = useState<WarmupResult[] | null>(null);
  const [failure, setFailure] = useState<UiError | null>(null);
  const lock = useNodeLock(node.id);
  const scheduleBusy = lock.busyReason !== null && !running;
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const toggle = (alias: string, checked: boolean) => {
    setSelected((current) =>
      checked ? [...current, alias] : current.filter((item) => item !== alias),
    );
  };

  /** 批次收口：无论弹窗还在不在，操作记录与设备刷新都要发生。 */
  const finish = (nextResults: WarmupResult[] | null, error: UiError | null) => {
    if (onFinished) onFinished(node.id);
    else snapshotStore.bumpOperationsVersion();
    if (!mountedRef.current) {
      // 用户已经关掉弹窗：逐账号结果落到运维栏，避免「关了就等于没跑」。
      const items = noticeItems(nextResults ?? []);
      snapshotStore.setBackgroundNotice({
        tone: error === null ? "ok" : "warn",
        text:
          error === null
            ? `${node.name}：${nextResults?.length ?? 0} 个账号已预热`
            : `${node.name}：预热没有全部完成 · ${error.title}`,
        ...(items.length === 0 ? {} : { items }),
      });
      return;
    }
    setRunning(false);
    setResults(nextResults);
    setFailure(error);
  };

  const start = async () => {
    if (disabledReason || selected.length === 0 || running || lock.busyReason !== null) return;
    setRunning(true);
    setFailure(null);
    setResults(null);
    try {
      const outcome = await lock.runWithLock("预热账号", () =>
        warmupCodex({ node_id: node.id, aliases: selected, all: false }),
      );
      // 部分成功（例如退出码 5）也带回了数据：行照常展示，批次错误单独说明。
      finish(
        outcome.data === null ? null : outcome.data.results,
        outcome.ok ? null : mapOutcomeError(outcome),
      );
    } catch (error) {
      finish(null, mapRuntimeError(error));
    }
  };

  const selectionReason = selected.length === 0 ? "先勾选要预热的账号" : undefined;
  const blockedReason = disabledReason ?? lock.busyReason ?? selectionReason;

  return (
    <Dialog
      title="预热账号"
      width="sm"
      canClose={!scheduleBusy}
      onClose={onClose}
      {...(running
        ? { footnote: "关闭后会在后台继续，结果会出现在运维栏和操作记录里。" }
        : {})}
      footer={
        <>
          <Button variant="secondary" disabled={scheduleBusy} onClick={onClose}>
            {running || results !== null ? "关闭" : "取消"}
          </Button>
          <Button variant="primary" onClick={() => void start()} disabled={running}
            {...reasonProps(blockedReason)}>
            {running ? "正在预热…" : "开始预热"}
          </Button>
        </>
      }
    >
      <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-3)" }}>
        {running ? (
          <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-2)" }}>
            <div className="indeterminate-bar" role="progressbar" aria-label="正在预热账号" />
            <p className="tabular-nums" style={{ color: "var(--ink-secondary)" }}>
              正在预热 {selected.length} 个账号…
            </p>
          </div>
        ) : null}

        {results === null && slots.length > 0 ? (
          <p className="field-hint tabular-nums">对选中的隔离运行槽发送一次轻量只读请求，用来激活或刷新 5 小时额度计时（每个账号约消耗 1 次请求，共用登录继续生效）。</p>
        ) : null}

        {results !== null ? (
          <ul style={{ display: "flex", flexDirection: "column", gap: "var(--sp-2)" }}>
            {results.map((result) => (
              <li
                key={result.alias}
                style={{ display: "flex", flexDirection: "column", gap: "var(--sp-1)" }}
              >
                <span className="truncate" style={{ fontWeight: 500 }}>
                  {result.alias}
                </span>
                {result.error === null ? (
                  <span className="tabular-nums field-hint">{windowsText(result)}</span>
                ) : (
                  <span className="field-hint">这个账号没预热成功：{result.error.message}</span>
                )}
              </li>
            ))}
          </ul>
        ) : slots.length === 0 ? (
          <p className="field-hint">这台设备还没有 Codex 隔离运行槽，先添加一个再预热。</p>
        ) : (
          <ul style={{ display: "flex", flexDirection: "column", gap: "var(--sp-2)" }}>
            {slots.map((alias) => (
              <li key={alias}>
                <label style={{ display: "flex", alignItems: "center", gap: "var(--sp-2)" }}>
                  <input
                    type="checkbox"
                    checked={selected.includes(alias)}
                    disabled={running}
                    onChange={(event) => toggle(alias, event.target.checked)}
                  />
                  <span className="truncate">{alias}</span>
                </label>
              </li>
            ))}
          </ul>
        )}

        {results === null ? (
          <WarmupScheduleSection node={node} slots={slots} selected={selected} disabled={running || !!disabledReason || lock.busyReason !== null} />
        ) : null}

        {failure === null ? null : (
          <ErrorBlock title={failure.title} nextAction={failure.nextAction} detail={failure.detail} />
        )}
      </div>
    </Dialog>
  );
}
