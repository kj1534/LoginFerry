// 从文件导入账号：本机走系统原生选择器，SSH / WSL 直接填目标设备上的路径。
//
// 本机路径框只读：只能通过「选择文件…」「选择目录…」写入，避免手打路径混入相对路径；
// 远端设备上没有本机的文件选择器，路径必须按目标设备的文件系统自己填。

import { useId, useRef, useState } from "react";

import type { UiError } from "../copy/errorCopy";
import { mapOutcomeError, mapRuntimeError } from "../copy/errorCopy";
import { aliasError } from "../copy/glossary";
import { accountImport, pickFilesystemPath } from "../lib/api";
import type { AccountProvider, NodeTarget, PickPathKind } from "../lib/types";
import { snapshotStore } from "../state/snapshotStore";
import { useNodeLock } from "../state/useNodeLock";
import { Button, ErrorBlock, reasonProps } from "../ui";

export type AddAccountImportPaneProps = {
  nodeId: string;
  /** 该设备的连接方式：决定路径是「本机选择」还是「远端手填」。 */
  target: NodeTarget;
  provider: AccountProvider;
  disabledReason: string | null;
  /** 导入成功后调用：关闭弹窗并刷新该设备。 */
  onImported: () => void;
};

export function AddAccountImportPane({
  nodeId,
  target,
  provider,
  disabledReason,
  onImported,
}: AddAccountImportPaneProps) {
  const [path, setPath] = useState("");
  const [alias, setAlias] = useState("");
  const [pathProblem, setPathProblem] = useState<string | null>(null);
  const [aliasProblem, setAliasProblem] = useState<string | null>(null);
  const [submitProblem, setSubmitProblem] = useState<string | null>(null);
  const [failure, setFailure] = useState<UiError | null>(null);
  const [busy, setBusy] = useState(false);
  const ids = { path: useId(), pathHint: useId(), alias: useId(), aliasHint: useId() };
  const pathRef = useRef<HTMLInputElement | null>(null);
  const aliasRef = useRef<HTMLInputElement | null>(null);
  const lock = useNodeLock(nodeId);
  const local = target.kind === "local";

  const pathProblemOf = (value: string): string | null =>
    value.trim() !== "" ? null : local ? "还没有选好要导入的位置" : "请填写导入位置";
  const aliasProblemOf = (value: string): string | null =>
    value.trim() === "" ? null : aliasError(value);

  const pick = async (kind: PickPathKind) => {
    setFailure(null);
    try {
      const picked = await pickFilesystemPath({
        kind,
        title: kind === "file" ? "选择要导入的账号文件" : "选择要导入的账号目录",
      });
      if (picked !== null) {
        setPath(picked);
        setPathProblem(null);
        setSubmitProblem(null);
      }
    } catch (error) {
      setFailure(mapRuntimeError(error));
    }
  };

  const submit = async () => {
    const badPath = pathProblemOf(path);
    const badAlias = aliasProblemOf(alias);
    setPathProblem(badPath);
    setAliasProblem(badAlias);
    setSubmitProblem(badPath ?? badAlias);
    if (badPath !== null) {
      pathRef.current?.focus();
      return;
    }
    if (badAlias !== null) {
      aliasRef.current?.focus();
      return;
    }
    setBusy(true);
    setFailure(null);
    try {
      const trimmed = alias.trim();
      const outcome = await lock.runWithLock("导入账号", () =>
        accountImport({
          node_id: nodeId,
          provider,
          // 空不空按 trim 判，路径本身原样传：末尾带空白的合法路径不能在路上被削掉。
          path,
          alias: trimmed === "" ? null : trimmed,
        }),
      );
      if (outcome.ok && outcome.data !== null) {
        onImported();
        return;
      }
      setFailure(mapOutcomeError(outcome));
    } catch (error) {
      setFailure(mapRuntimeError(error));
    } finally {
      snapshotStore.bumpOperationsVersion();
      setBusy(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-3)" }}>
      {local ? (
        <div style={{ display: "flex", gap: "var(--sp-2)" }}>
          <Button variant="secondary" onClick={() => void pick("file")}>
            选择文件…
          </Button>
          <Button variant="secondary" onClick={() => void pick("directory")}>
            选择目录…
          </Button>
        </div>
      ) : null}
      <div>
        <label htmlFor={ids.path} style={{ display: "block", marginBottom: "var(--sp-1)" }}>
          导入位置
        </label>
        <input
          id={ids.path}
          ref={pathRef}
          name="importPath"
          className="field-input"
          value={path}
          readOnly={local}
          spellCheck={false}
          autoComplete="off"
          title={path === "" ? undefined : path}
          placeholder={local ? "还没选择" : "例如 /home/me/codex-auth.json"}
          aria-invalid={pathProblem !== null}
          aria-describedby={ids.pathHint}
          onChange={(event) => {
            setPath(event.target.value);
          setPathProblem(null);
            setSubmitProblem(null);
          }}
          onBlur={() => setPathProblem(local ? null : pathProblemOf(path))}
        />
        <p id={ids.pathHint} className={pathProblem === null ? "field-hint" : "field-error"}>
          {pathProblem ??
            (local
              ? "用上面的按钮选择本机上的文件或目录。"
              : "请填写目标设备（SSH / WSL）上的文件或目录路径")}
        </p>
      </div>
      <div>
        <label htmlFor={ids.alias} style={{ display: "block", marginBottom: "var(--sp-1)" }}>
          账号别名（可不填）
        </label>
        <input
          id={ids.alias}
          ref={aliasRef}
          name="alias"
          className="field-input"
          value={alias}
          spellCheck={false}
          autoComplete="off"
          aria-invalid={aliasProblem !== null}
          aria-describedby={ids.aliasHint}
          onChange={(event) => { setAlias(event.target.value); setAliasProblem(null); setSubmitProblem(null); }}
          onBlur={() => setAliasProblem(aliasProblemOf(alias))}
          placeholder="例如 work"
        />
        <p id={ids.aliasHint} className={aliasProblem === null ? "field-hint" : "field-error"}>
          {aliasProblem ?? "留空时沿用导入文件里的账号名。"}
        </p>
      </div>
      <div>
        <Button variant="primary" onClick={() => void submit()} disabled={busy}
          {...reasonProps(disabledReason ?? lock.busyReason)}>
          {busy ? "正在导入…" : "导入并验证"}
        </Button>
      </div>
      <div role="alert">
        {submitProblem === null ? null : <p className="field-error">{submitProblem}</p>}
        {failure === null ? null : (
          <ErrorBlock title={failure.title} nextAction={failure.nextAction} detail={failure.detail} />
        )}
      </div>
    </div>
  );
}
