// 操作记录：按时间倒序，可按设备筛选、只看失败；每行有显式的「详情」按钮展开等宽详情。
//
// 展开只由「详情 / 收起」按钮触发（带 `aria-expanded` 与 `aria-controls`），整行不再可点，
// 避免点行查看详情这种半隐藏交互。操作完成后 `operationsVersion` 变化会自动重新拉取。

import { Fragment, useEffect, useMemo, useState } from "react";
import { Copy } from "lucide-react";

import type { UiError } from "../copy/errorCopy";
import { mapRuntimeError } from "../copy/errorCopy";
import { describeOperation, operationResultLabel } from "../copy/opLogCopy";
import { listOperations } from "../lib/api";
import { formatLocalTime } from "../lib/format";
import type { ManagedNode, OperationRecord } from "../lib/types";
import { useSnapshotStore } from "../state/snapshotStore";
import { Button, ErrorBlock, SkeletonGroup } from "../ui";

export interface OperationLogProps {
  nodes: ManagedNode[];
}

const ROW = { display: "flex", alignItems: "center", gap: "var(--sp-2)" } as const;

export function OperationLog({ nodes }: OperationLogProps) {
  const [attempt, setAttempt] = useState(0);
  const operationsVersion = useSnapshotStore().operationsVersion;
  const [records, setRecords] = useState<OperationRecord[] | null>(null);
  const [failure, setFailure] = useState<UiError | null>(null);
  const [device, setDevice] = useState("all");
  const [onlyFailed, setOnlyFailed] = useState(false);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [copyState, setCopyState] = useState<{ id: string; ok: boolean } | null>(null);

  // 任何写操作完成后 `operationsVersion` 都会 +1：已打开的记录页自动重取。
  useEffect(() => {
    let active = true;
    listOperations().then(
      (loaded) => {
        if (active) { setRecords(loaded); setFailure(null); }
      },
      (error: unknown) => {
        if (!active) return;
        setFailure(mapRuntimeError(error, "没能读取操作记录"));
      },
    );
    return () => {
      active = false;
    };
  }, [operationsVersion, attempt]);

  useEffect(() => {
    if (copyState === null) return;
    const timer = window.setTimeout(() => setCopyState(null), 2000);
    return () => window.clearTimeout(timer);
  }, [copyState]);

  const devices = useMemo(() => {
    const map = new Map<string, string>();
    for (const node of nodes) map.set(node.id, node.name);
    for (const record of records ?? []) {
      if (record.node_id !== null && !map.has(record.node_id)) {
        map.set(record.node_id, record.node_name ?? record.node_id);
      }
    }
    return [...map.entries()].map(([id, name]) => ({ id, name }));
  }, [nodes, records]);

  const deviceLabel = devices.find((option) => option.id === device)?.name ?? "全部设备";

  const visible = useMemo(
    () =>
      [...(records ?? [])]
        .sort((left, right) => right.at.localeCompare(left.at))
        .filter((record) => (device === "all" || record.node_id === device) && (!onlyFailed || !record.ok)),
    [records, device, onlyFailed],
  );

  const copy = async (record: OperationRecord) => {
    try {
      await navigator.clipboard.writeText(record.detail ?? "没有更多信息");
      setCopyState({ id: record.id, ok: true });
    } catch {
      setCopyState({ id: record.id, ok: false });
    }
  };

  const toggle = (id: string) => setExpandedId((current) => (current === id ? null : id));
  const dense = visible.length > 50;

  return (
    <section>
      <div className="section-header">
        <h2>操作记录</h2>
        <div style={ROW}>
          <select className="field-select" value={device} title={deviceLabel} aria-label="按设备筛选"
            onChange={(event) => setDevice(event.target.value)}>
            <option value="all">全部设备</option>
            {devices.map((option) => (
              <option key={option.id} value={option.id}>{option.name}</option>
            ))}
          </select>
          <label style={ROW}>
            <input type="checkbox" checked={onlyFailed}
              onChange={(event) => setOnlyFailed(event.target.checked)} />
            <span>仅看失败</span>
          </label>
        </div>
      </div>

      {failure === null ? null : (
        <ErrorBlock actions={<Button onClick={() => setAttempt(n => n + 1)}>重新读取</Button>} title={failure.title} nextAction={failure.nextAction} detail={failure.detail} />
      )}

      {records === null && failure ? null : records === null ? (
        <SkeletonGroup lines={4} label="正在读取操作记录" />
      ) : records.length === 0 ? (
        <p className="field-hint">还没有操作记录。切换账号、预热或纳管设备之后，这里会按时间倒序列出。</p>
      ) : visible.length === 0 ? (
        <p className="field-hint">没有符合条件的记录。换个设备，或者取消「仅看失败」再看看。</p>
      ) : (
        <table className="data-table">
          <caption className="sr-only">最近的操作记录</caption>
          <thead>
            <tr>
              <th scope="col" style={{ width: 112 }}>时间</th>
              <th scope="col" style={{ width: 140 }}>设备</th>
              <th scope="col" style={{ width: 156 }}>动作</th>
              <th scope="col" style={{ width: 72 }}>结果</th>
              <th scope="col">摘要</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((record) => {
              const copyText = describeOperation(record);
              const expanded = expandedId === record.id;
              const detailId = `op-detail-${record.id}`;
              return (
                <Fragment key={record.id}>
                  <tr className={dense ? "virtual-row" : undefined}>
                    <td className="tabular-nums">{formatLocalTime(record.at)}</td>
                    <td className="truncate" title={record.node_name ?? undefined}>{record.node_name ?? "—"}</td>
                    <td className="truncate" title={copyText.title}>
                      {copyText.title}
                      {copyText.tag === null ? null : <span className="tag">{copyText.tag}</span>}
                    </td>
                    <td>
                      <span className={record.ok ? "tag" : "tag tag--danger"}>
                        {operationResultLabel(record.ok)}
                      </span>
                    </td>
                    <td>
                      <div style={ROW}>
                        <span className="truncate" style={{ flex: "1 1 auto" }} title={copyText.summary}>
                          {copyText.summary}
                        </span>
                        <Button
                          variant="ghost"
                          size="sm"
                          aria-expanded={expanded}
                          aria-controls={expanded ? detailId : undefined}
                          onClick={() => toggle(record.id)}
                        >
                          {expanded ? "收起" : "详情"}
                        </Button>
                      </div>
                    </td>
                  </tr>
                  {expanded ? (
                    <tr id={detailId} className="data-table-detail">
                      <td colSpan={5} style={{ textAlign: "left", whiteSpace: "normal" }}>
                        <div style={{ ...ROW, marginBottom: "var(--sp-2)" }}>
                          <span className="field-hint">技术详情</span>
                          <Button variant="ghost" size="sm" icon={<Copy size={14} aria-hidden="true" />}
                            onClick={() => void copy(record)}>
                            {copyState?.id === record.id && copyState.ok ? "已复制" : "复制详情"}
                          </Button>
                          <span role="status" aria-live="polite" className={copyState?.id === record.id && !copyState.ok ? "field-error" : "sr-only"}>
                            {copyState?.id !== record.id
                              ? ""
                              : copyState.ok
                                ? "已复制技术详情"
                                : "复制失败，请手动选中复制"}
                          </span>
                        </div>
                        <pre className="mono" style={{ margin: 0, whiteSpace: "pre-wrap", wordBreak: "break-all" }}>
                          {record.detail ?? "没有更多信息"}
                        </pre>
                      </td>
                    </tr>
                  ) : null}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      )}
    </section>
  );
}
