import { useId, useRef, useState } from "react";

import type { UiError } from "../copy/errorCopy";
import { mapOutcomeError, mapRuntimeError } from "../copy/errorCopy";
import { aliasError, ALIAS_HINT, CODEX_SCOPE_LABEL } from "../copy/glossary";
import { accountSave } from "../lib/api";
import { actionData } from "../lib/view";
import type { AccountProvider, ManagedNode } from "../lib/types";
import { snapshotStore } from "../state/snapshotStore";
import { useNodeLock } from "../state/useNodeLock";
import { Button, Dialog, ErrorBlock, reasonProps } from "../ui";

export function SaveCurrentLoginDialog({ node, provider, disabledReason, onClose, onSaved, inline = false }: {
  inline?: boolean;
  node: ManagedNode;
  provider: AccountProvider;
  disabledReason: string | null;
  onClose: () => void;
  onSaved: (nodeId: string) => Promise<unknown>;
}) {
  const nodeId = node.id;
  const scope = provider === "codex" ? "desktop" : null;
  const source = provider === "codex" ? `Codex ${CODEX_SCOPE_LABEL.desktop}` : "AGY 默认端";
  const [alias, setAlias] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [failure, setFailure] = useState<UiError | null>(null);
  const [busy, setBusy] = useState(false);
  const aliasId = useId();
  const hintId = useId();
  const aliasRef = useRef<HTMLInputElement | null>(null);
  const lock = useNodeLock(nodeId);

  const submit = async () => {
    setSubmitted(true);
    const invalid = aliasError(alias);
    setProblem(invalid);
    if (invalid !== null) {
      aliasRef.current?.focus();
      return;
    }
    setBusy(true);
    setFailure(null);
    try {
      const outcome = await lock.runWithLock("保存账号", () =>
        accountSave({ node_id: nodeId, provider, alias: alias.trim(), scope }),
      );
      const receipt = actionData(outcome.data);
      if (outcome.ok && receipt?.action === "save" && receipt.provider === provider && receipt.alias === alias.trim()
        && (receipt.scope ?? null) === scope) {
        snapshotStore.setBackgroundNotice({ tone: "ok", text: node.name + " · 已将 " + source + " 保存为 " + receipt.alias + "。" });
        onClose();
        void onSaved(nodeId);
        return;
      }
      setFailure(outcome.ok ? { title: "保存结果与所选账号不符", nextAction: "请刷新设备状态，核对已保存的账号。", detail: "" }
        : mapOutcomeError(outcome));
    } catch (error) {
      setFailure(mapRuntimeError(error));
    } finally {
      snapshotStore.bumpOperationsVersion();
      setBusy(false);
    }
  };

  const saveButton = (
        <Button variant="primary" onClick={() => void submit()} disabled={busy}
          {...reasonProps(disabledReason ?? lock.busyReason)}>
          {busy ? "正在保存…" : "保存到列表"}
        </Button>
  );
  const form = (
      <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-3)" }}>
        <p className="field-hint">为 {node.name} 上的 {source} 登录取个别名，以后可以从列表切回来。保存后仍使用当前账号。</p>
        <div>
          <label htmlFor={aliasId} style={{ display: "block", marginBottom: "var(--sp-1)" }}>
            账号别名
          </label>
          <input
            id={aliasId}
            ref={aliasRef}
            name="alias"
            className="field-input"
            disabled={busy} value={alias}
            onKeyDown={e => { if (e.key === "Enter" && !e.nativeEvent.isComposing && !busy && !disabledReason) void submit(); }}
            spellCheck={false}
            autoComplete="off"
            required
            aria-invalid={problem !== null}
            aria-describedby={hintId}
            onChange={(event) => { setAlias(event.target.value); setProblem(null); setSubmitted(false); }}
            onBlur={() => setProblem(aliasError(alias))}
            placeholder="例如 work"
          />
          <p id={hintId} className={problem === null ? "field-hint" : "field-error"}>
            {problem ?? ALIAS_HINT}
          </p>
        </div>
        <div className="sr-only" role="alert">{submitted ? problem : null}</div>
        <div role="alert">
          {failure === null ? null : (
            <ErrorBlock title={failure.title} nextAction={failure.nextAction} detail={failure.detail} />
          )}
        </div>
      </div>
  );
  if (inline) return <>{form}<div>{saveButton}</div></>;
  return (
    <Dialog canClose={!busy} title="把当前登录存进列表" width="md" onClose={onClose}
      footer={<>
        <Button disabled={busy} onClick={onClose}>取消</Button>
        {saveButton}
      </>}>
      {form}
    </Dialog>
  );
}
