// Magpie 模型标注：默认展示只读解析表，点「编辑原文」才切到等宽编辑器。
//
// 表格数据直接来自后端返回的 `annotations[]`；解析失败时保留用户原文，只在上方说明原因。

import { snapshotStore } from "../state/snapshotStore";
import { useEffect, useState } from "react";

import { mapRuntimeError } from "../copy/errorCopy";
import type { UiError } from "../copy/errorCopy";
import { getMagpieAnnotations, saveMagpieAnnotations } from "../lib/api";
import type { MagpieAnnotation, MagpieAnnotationsState } from "../lib/types";
import { Button, ErrorBlock, InlineNotice, SkeletonGroup } from "../ui";
import { AnnotationEditor } from "./AnnotationEditor";

export interface AnnotationTableProps {
  annotations: MagpieAnnotation[];
}

export function AnnotationTable({ annotations }: AnnotationTableProps) {
  if (annotations.length === 0) {
    return <p className="field-hint">这个标注文件里还没有模型倍率。</p>;
  }

  return (
    <table className="data-table">
      <caption className="sr-only">Magpie 模型标注</caption>
      <colgroup>
        <col />
        <col style={{ width: 96 }} />
        <col style={{ width: 112 }} />
        <col style={{ width: 220 }} />
      </colgroup>
      <thead>
        <tr>
          <th scope="col">模型</th>
          <th scope="col">倍率</th>
          <th scope="col">优惠截止</th>
          <th scope="col">备注</th>
        </tr>
      </thead>
      <tbody>
        {annotations.map((annotation) => (
          <tr key={`${annotation.model}:${annotation.multiplier}`}>
            <td className="mono truncate" title={annotation.model}>{annotation.model}</td>
            <td className="tabular-nums">{annotation.multiplier}</td>
            <td className="tabular-nums">{annotation.promo_until ?? "—"}</td>
            <td className="truncate" title={annotation.note ?? undefined}>{annotation.note ?? "—"}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function AnnotationSection({ path }: { path: string | null }) {
  const [loadedPath, setLoadedPath] = useState(path);
  const [attempt, setAttempt] = useState(0);
  const [state, setState] = useState<MagpieAnnotationsState | null>(null);
  const [loading, setLoading] = useState(true);
  const [editing, setEditing] = useState(false);
  const [saving, setSaving] = useState(false);
  const [loadError, setLoadError] = useState<UiError | null>(null);
  const [saveError, setSaveError] = useState<UiError | null>(null);

  useEffect(() => {
    if (editing) return;
    let active = true;
    setLoading(true);
    setState(null);
    setLoadError(null);
    getMagpieAnnotations().then(
      (loaded) => {
        if (!active) return;
        setLoadedPath(path);
        setState(loaded);
        setLoading(false);
      },
      (error: unknown) => {
        if (!active) return;
        setLoadError(mapRuntimeError(error, "没能读取 Magpie 标注"));
        setLoading(false);
      },
    );
    return () => {
      active = false;
    };
  }, [path, attempt, editing]);

  const save = async (text: string) => {
    if (!state || loadedPath !== path) return;
    setSaving(true);
    setSaveError(null);
    try {
      const saved = await saveMagpieAnnotations({ text, expected_path: state.path });
      snapshotStore.bumpOperationsVersion();
      void snapshotStore.quota.batch(snapshotStore.getState().nodes
        .filter(node => node.enabled && snapshotStore.getState().snapshots[node.id]?.status.data?.providers.magpie.configured)
        .map(node => ({ node, query: { provider: "magpie" } })), "Magpie");
      setState(saved);
      setEditing(false);
    } catch (error) {
      setSaveError(mapRuntimeError(error, "标注没有保存成功"));
    } finally {
      setSaving(false);
    }
  };

  return (
    <section>
      <div className="section-header">
        <h2>Magpie 模型标注</h2>
        {editing ? null : (
          <Button
            variant="secondary"
            onClick={() => {
              setSaveError(null);
              setEditing(true);
            }}
            disabled={state === null || loadedPath !== path || !!state.error?.includes("敏感") || !!state.error?.includes("无法读取")}
          >
            编辑原文
          </Button>
        )}
      </div>

      {loading ? <SkeletonGroup lines={3} label="正在读取 Magpie 标注" /> : null}
      {loadError === null ? null : (
        <ErrorBlock actions={<Button onClick={() => setAttempt(v => v + 1)}>重新读取</Button>} title={loadError.title} nextAction={loadError.nextAction} detail={loadError.detail} />
      )}

      {state === null ? null : (
        <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-2)" }}>
          <p className="field-hint mono truncate" title={state.path}>
            {state.exists ? state.path : `${state.path}（文件还不存在）`}
          </p>
          {state.error === null ? null : (
            <InlineNotice tone="warn" truncate>
              标注读取异常，{state.error}
            </InlineNotice>
          )}
          {editing ? (
            <AnnotationEditor
              text={state.text}
              saving={saving}
              changed={loadedPath !== path}
              error={saveError}
              onSave={(text) => void save(text)}
              onCancel={() => {
                setSaveError(null);
                setEditing(false);
              }}
            />
          ) : (
            <AnnotationTable annotations={state.annotations} />
          )}
        </div>
      )}
    </section>
  );
}
