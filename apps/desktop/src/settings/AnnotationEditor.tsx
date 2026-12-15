// Magpie 标注原文编辑器：等宽多行输入，保存失败时保留草稿不丢字。
//
// 解析失败由后端拒绝这次保存，草稿一直留在输入框里，只在上面加一条人话说明。

import { useId, useState } from "react";

import type { UiError } from "../copy/errorCopy";
import { Button, ErrorBlock } from "../ui";

export interface AnnotationEditorProps {
  /** 打开编辑器时的原文；之后由本地草稿接管。 */
  text: string;
  saving: boolean;
  changed: boolean;
  error: UiError | null;
  onSave: (text: string) => void;
  onCancel: () => void;
}

export function AnnotationEditor({ text, saving, changed, error, onSave, onCancel }: AnnotationEditorProps) {
  const id = useId();
  const [draft, setDraft] = useState(text);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-2)" }}>
      {error === null ? null : (
        <ErrorBlock title={error.title} nextAction={error.nextAction} detail={error.detail} />
      )}

      <label htmlFor={id} className="field-hint">标注原文</label>
      <textarea
        id={id}
        className="field-textarea"
        style={{ minHeight: 220 }}
        spellCheck={false}
        disabled={saving} value={draft}
        onChange={(event) => setDraft(event.target.value)}
      />

      <div style={{ display: "flex", alignItems: "center", gap: "var(--sp-2)" }}>
        <Button variant="primary" onClick={() => onSave(draft)} disabled={saving || changed}>
          {saving ? "正在保存…" : "保存"}
        </Button>
        <Button variant="ghost" onClick={onCancel} disabled={saving}>
          取消
        </Button>
        <span className="field-hint">{changed ? "文件路径已更改。请先复制草稿，再取消编辑并重新读取。" : "保存后可在表格中查看解析结果。"}</span>
      </div>
    </div>
  );
}
