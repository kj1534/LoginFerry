// 移除确认弹窗：设备只从桌面列表移除，账号只移除这一侧槽位。
//
// 真正的删除动作由调用方注入（并在节点锁内执行），这里只负责确认与报错展示。

import { useState } from "react";

import type { UiError } from "../copy/errorCopy";
import { mapRuntimeError } from "../copy/errorCopy";
import { CODEX_SCOPE_SHORT } from "../copy/glossary";
import type { AccountProvider, AccountScope, ManagedNode } from "../lib/types";
import { Button, Dialog, ErrorBlock } from "../ui";

export type RemoveTarget =
  | { kind: "node"; node: ManagedNode }
  | {
      kind: "account";
      provider: AccountProvider;
      alias: string;
      scope: AccountScope | null;
    };

export type ConfirmRemoveDialogProps = {
  target: RemoveTarget;
  onClose: () => void;
  /** 真正执行删除；抛错时由本弹窗展示人话报错。 */
  onConfirm: () => Promise<void>;
};

function describe(target: RemoveTarget): { title: string; subject: string; note: string } {
  if (target.kind === "node") {
    return {
      title: "移除设备",
      subject: target.node.name,
      note: "仅从桌面列表移除，不删除该设备上的账号文件。",
    };
  }
  const scope = target.scope === null ? "" : ` · ${CODEX_SCOPE_SHORT[target.scope]}`;
  return {
    title: "移除账号",
    subject: `${target.alias}${scope}`,
    note: "只移除这一侧保存的登录信息，同设备上的其他账号不受影响。",
  };
}

export function ConfirmRemoveDialog({ target, onClose, onConfirm }: ConfirmRemoveDialogProps) {
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<UiError | null>(null);
  const copy = describe(target);

  const confirm = () => {
    setBusy(true);
    setFailure(null);
    void onConfirm()
      .catch((error: unknown) => setFailure(mapRuntimeError(error)))
      .finally(() => setBusy(false));
  };

  return (
    <Dialog canClose={!busy}
      title={copy.title}
      width="sm"
      onClose={onClose}
      footer={
        <>
          <Button variant="secondary" disabled={busy} onClick={onClose}>
            取消
          </Button>
          <Button variant="danger" onClick={confirm} disabled={busy}>
            {busy ? "正在移除…" : "移除"}
          </Button>
        </>
      }
    >
      <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-3)" }}>
        <p style={{ fontWeight: 500, wordBreak: "break-word" }}>{copy.subject}</p>
        <p style={{ color: "var(--ink-secondary)" }}>{copy.note}</p>
        {failure === null ? null : (
          <ErrorBlock title={failure.title} nextAction={failure.nextAction} detail={failure.detail} />
        )}
      </div>
    </Dialog>
  );
}
