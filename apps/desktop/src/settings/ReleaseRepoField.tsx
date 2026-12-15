// Release 仓库：只收 `owner/repo`，留空优先使用安装包内的同版资源。

import { useId } from "react";

export interface ReleaseRepoFieldProps {
  value: string;
  onChange: (value: string) => void;
}

export function ReleaseRepoField({ value, onChange }: ReleaseRepoFieldProps) {
  const id = useId();
  const hintId = `${id}-hint`;
  return (
    <div>
      <label htmlFor={id} style={{ display: "block", marginBottom: "var(--sp-1)" }}>Release 仓库（GitHub）</label>
      <input id={id} name="release_repo" className="field-input mono" style={{ maxWidth: 280 }} type="text"
        value={value} placeholder="owner/repo" autoComplete="off" spellCheck={false}
        aria-describedby={hintId} onChange={(event) => onChange(event.target.value)} />
      <p id={hintId} className="field-hint">留空优先使用随附的离线包。填写后从指定仓库下载 acct。</p>
    </div>
  );
}
