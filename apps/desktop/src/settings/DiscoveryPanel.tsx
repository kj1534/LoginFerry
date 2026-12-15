// 扫描可纳管的设备：已有设备时默认收起，零设备时展开。
//
// 扫描分两步：`discover_nodes` 列出候选，再每批最多 8 台只读探测。某一批失败只影响该批，
// 可以单独重试；缺 acct 的设备可以就地一键安装，装完只回填该行的探测结果。筛选与搜索在结果区。

import type { CSSProperties } from "react";
import { useId, useMemo, useState } from "react";

import { mapRuntimeError } from "../copy/errorCopy";
import type { UiError } from "../copy/errorCopy";
import { importDiscoveredNodes } from "../lib/api";
import type { ManagedNode } from "../lib/types";
import { targetKey } from "../state/snapshotMerge";
import { snapshotStore } from "../state/snapshotStore";
import { Button, ErrorBlock, InlineNotice } from "../ui";
import type { DiscoveryRow } from "./DiscoveryTable";
import { DiscoveryResults, isImportable } from "./DiscoveryTable";
import { useBatchedProbe } from "./useBatchedProbe";

export interface DiscoveryPanelProps {
  nodes: ManagedNode[];
}

const META: CSSProperties = { fontSize: "var(--fs-meta)", lineHeight: "var(--lh-meta)", color: "var(--ink-tertiary)" };
const ROW: CSSProperties = { display: "flex", alignItems: "center", gap: "var(--sp-3)", flexWrap: "wrap" };
const STACK: CSSProperties = { display: "flex", flexDirection: "column", gap: "var(--sp-3)", paddingTop: "var(--sp-3)" };

export function DiscoveryPanel({ nodes }: DiscoveryPanelProps) {
  const probe = useBatchedProbe();
  const progressId = useId();
  const [selected, setSelected] = useState<ReadonlySet<string>>(() => new Set<string>());
  const [installing, setInstalling] = useState<ReadonlySet<string>>(() => new Set<string>());
  const [importing, setImporting] = useState(false);
  const [failure, setFailure] = useState<UiError | null>(null);

  const managed = useMemo(() => new Set(nodes.map((node) => node.id)), [nodes]);
  const rows = useMemo<DiscoveryRow[]>(() => {
    const byId = new Map(probe.results.map((result) => [result.candidate.id, result]));
    return probe.batches.flatMap((batch) =>
      batch.candidates.map((candidate) => ({ candidate, result: byId.get(candidate.id) ?? null })),
    );
  }, [probe.batches, probe.results]);
  const chosen = useMemo(
    () =>
      rows.flatMap((row) => {
        const { id } = row.candidate;
        if (row.result === null || !selected.has(id) || managed.has(id) || !isImportable(row)) return [];
        return [row.result];
      }),
    [rows, selected, managed],
  );

  const busy = probe.phase === "discovering" || probe.phase === "probing";
  const hasPending = probe.batches.some((batch) => batch.status === "pending");
  const ratio = probe.total === 0 ? 0 : probe.checked / probe.total;
  const discoveryFailure =
    probe.discoveryError === null ? null : mapRuntimeError(probe.discoveryError, "没能列出候选设备");

  const toggle = (id: string) => {
    setSelected((previous) => {
      const next = new Set(previous);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const scan = async () => {
    setFailure(null);
    setSelected(new Set<string>());
    await probe.start();
  };

  const markBusy = (id: string, active: boolean) => {
    setInstalling(previous => {
      const next = new Set(previous);
      if (active) next.add(id);
      else next.delete(id);
      return next;
    });
  };

  const importSelected = async () => {
    if (chosen.length === 0) return;
    setImporting(true);
    setFailure(null);
    try {
      const next = await snapshotStore.mutateRoster(async apply => {
        const roster = await importDiscoveredNodes(chosen);
        apply({ nodes: roster, snapshot: null });
        snapshotStore.bumpOperationsVersion();
        return snapshotStore.getState().nodes;
      });
      const added = chosen.filter(({ candidate }) => next.some(n => n.id === candidate.id && targetKey(n.target) === targetKey(candidate.target)));
      if (added.length !== chosen.length) setFailure(mapRuntimeError("已有相同连接地址，请查看纳管设备。", "部分设备未重复添加"));
      void Promise.all(added.map(({ candidate }) => snapshotStore.refreshNodeState(candidate.id)));
      setSelected(new Set<string>());
    } catch (error) {
      setFailure(mapRuntimeError(error, "纳管设备没有完成"));
    } finally {
      setImporting(false);
    }
  };

  return (
    <details open={nodes.length === 0} style={{ borderTop: "1px solid var(--line-divider)", paddingTop: "var(--sp-3)" }}>
      <summary style={{ cursor: "pointer", fontWeight: 600, fontSize: "var(--fs-section)" }}>扫描可纳管的设备</summary>

      <div style={STACK}>
        <div style={ROW}>
          <Button variant="secondary" onClick={() => void scan()} disabled={busy || importing || installing.size > 0}>
            {probe.batches.length === 0 ? "开始扫描" : "重新扫描"}
          </Button>
          {probe.phase === "cancelled" && hasPending ? (
            <Button variant="secondary" onClick={() => void probe.resume()}>继续扫描</Button>
          ) : null}
          {probe.total === 0 ? null : (
            <span id={progressId} className="tabular-nums" style={META}>
              已检查 {probe.checked} / {probe.total} 台
            </span>
          )}
          {busy ? (
            <Button variant="ghost" onClick={probe.cancel}>
              停止扫描
            </Button>
          ) : null}
        </div>

        {probe.total === 0 ? null : (
          <div className="quota-bar" role="progressbar" aria-labelledby={progressId}
            aria-valuemin={0} aria-valuemax={probe.total} aria-valuenow={probe.checked}>
            <div className="quota-bar-fill" style={{ transform: `scaleX(${ratio})` }} />
          </div>
        )}

        {probe.phase === "discovering" ? (
          <><div className="indeterminate-bar" aria-hidden="true" /><p style={META}>正在列出候选设备…</p></>
        ) : null}

        {discoveryFailure === null ? null : (
          <ErrorBlock title={discoveryFailure.title} nextAction={discoveryFailure.nextAction} detail={discoveryFailure.detail} />
        )}

        {probe.batches.map((batch, index) => batch.status === "failed" ? (
          <InlineNotice key={batch.id} tone="warn" className="tabular-nums" truncate
            action={<Button variant="ghost" size="sm" disabled={busy || importing} onClick={() => void probe.retryBatch(index)}>重试这一批</Button>}>
            第 {index + 1} 批（{batch.candidates.length} 台）· {mapRuntimeError(batch.error, "这一批没检查成功").title}
          </InlineNotice>
        ) : null)}

        {probe.batches.length === 0 ? (
          <p style={META}>
            {probe.phase === "done"
              ? "没有发现可以纳管的候选设备。手动添加一台也可以。"
              : "扫描只读取本机的 SSH 配置与 WSL 发行版列表，再逐台做一次只读检查，不会写入任何设备。"}
          </p>
        ) : (
          <DiscoveryResults
            rows={rows}
            nodes={nodes}
            selected={selected}
            managed={managed}
            importing={importing || busy || installing.size > 0}
            importCount={chosen.length}
            onToggle={toggle}
            onBusy={markBusy}
            onChecked={probe.updateResult}
            onImport={() => void importSelected()}
          />
        )}

        {failure === null ? null : (
          <ErrorBlock title={failure.title} nextAction={failure.nextAction} detail={failure.detail} />
        )}
      </div>
    </details>
  );
}
