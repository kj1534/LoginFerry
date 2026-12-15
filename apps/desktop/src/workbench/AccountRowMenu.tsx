import type { RefreshNode } from "../state/snapshotMerge";
// 账号行尾 `⋯` 菜单与重命名 / 移除弹窗：Codex 与 AGY 两处账号行共用，写操作先抢节点锁。

import { useId, useRef, useState } from "react";

import { VERIFY_DESCRIPTION } from "../copy/actionCopy";
import type { UiError } from "../copy/errorCopy";
import { mapRuntimeError } from "../copy/errorCopy";
import { ALIAS_HINT, HEADLESS_ALIAS_HINT, loginAliasError } from "../copy/glossary";
import { accountRemove, accountRename } from "../lib/api";
import type { AccountActionData, AccountProvider, AccountScope, ManagedNode } from "../lib/types";
import { actionData } from "../lib/view";
import { useAccountVerification } from "./useAccountVerification";
import { snapshotStore } from "../state/snapshotStore";
import { useNodeLock } from "../state/useNodeLock";
import type { MenuEntry, MenuItem } from "../ui";
import { Button, Dialog, Menu } from "../ui";
import { VerifyActionNotice } from "./VerifyActionNotice";

export interface AccountRowMenuProps {
  node: ManagedNode;
  provider: AccountProvider;
  alias: string;
  scope: AccountScope | null;
  /** 设备离线或设备持锁时的统一禁用原因。 */
  disabledReason: string | null;
  onRefreshNode: RefreshNode;
  onNote: (text: string, tone: "ok" | "warn") => void;
  /** 验证结果带回账号动作页链接时的回调（AGY 用它展示行内验证入口）。 */
  onActionResult?: (result: AccountActionData) => void;
  /** 供应商特有动作，例如 AGY 的 Chrome 配置菜单组。 */
  extraItems?: ReadonlyArray<MenuEntry>;
}

type Mode = "rename" | "remove" | null;

export function AccountRowMenu({
  node,
  provider,
  alias,
  scope,
  disabledReason,
  onRefreshNode,
  onNote,
  onActionResult,
  extraItems,
}: AccountRowMenuProps) {
  const lock = useNodeLock(node.id);
  const { verify, actionNotice, dismiss } = useAccountVerification({
    node, provider, alias, scope, onNote, onRefreshNode, ...(onActionResult ? { onActionResult } : {}),
  });
  const [mode, setMode] = useState<Mode>(null);
  const [failure, setFailure] = useState<UiError | null>(null);
  const [aliasInvalid, setAliasInvalid] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const draft = useRef(alias);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const fieldId = useId();
  const hintId = useId();
  const errorId = useId();
  const blocked =
    disabledReason ?? lock.busyReason;
  /** 输入框下方的提示：先报格式问题，其次才是上一次操作失败。 */
  const fieldError = aliasInvalid ?? (mode === "rename" ? (failure?.title ?? null) : null);

  const run = async (reason: string, task: () => Promise<void>) => {
    if (blocked) return;
    setBusy(true);
    setFailure(null);
    try {
      await lock.runWithLock(reason, task);
      setMode(null);
      snapshotStore.bumpOperationsVersion();
      if (mode !== "rename") void onRefreshNode(node.id);
    } catch (caught) {
      setFailure(mapRuntimeError(caught, "操作没有完成"));
    } finally {
      setBusy(false);
    }
  };

  const confirm = () => {
    if (mode === "remove") {
      void run("移除账号", async () => {
        const outcome = await accountRemove({ node_id: node.id, provider, alias, scope });
        if (!outcome.ok) {
          throw new Error(outcome.error ?? "移除没有完成");
        }
      });
      return;
    }
    const next = draft.current.trim();
    const invalid = loginAliasError(next, scope, node.os_hint);
    if (invalid !== null) {
      setAliasInvalid(invalid);
      inputRef.current?.focus();
      return;
    }
    setAliasInvalid(null);
    if (next === alias) {
      setMode(null);
      return;
    }
    void run("重命名账号", async () => {
      const request = {
        node_id: node.id,
        provider,
        old_alias: alias,
        new_alias: next,
        scope,
      };
      const outcome = await accountRename(request);
      if (!outcome.ok) {
        throw new Error(outcome.error ?? "重命名没有完成");
      }
      const result = actionData(outcome.data);
      if (!result || result.action !== "rename" || result.provider !== provider || result.alias !== next
          || result.previous_alias !== alias || (result.scope !== null && result.scope !== scope)) {
        void snapshotStore.refreshNodeState(node.id);
        throw new Error("返回的账号与所选账号不一致，正在核对设备。");
      }
      snapshotStore.renameAccount(request, node);
    });
  };

  const item = (key: string, label: string, description: string, onSelect: () => void): MenuItem =>
    blocked === null ? { key, label, description, onSelect }
      : { key, label, description, onSelect, disabledReason: blocked };

  const renameDescription = scope === "headless" ? "更改隔离槽目录名，并更新绑定到该槽的作业。"
    : "更改已保存账号在列表中的别名。";
  const removeDescription = scope === "headless" ? `移除 ${alias}，清除隔离槽登录凭据及作业绑定。`
    : provider === "agy" ? `移除 ${alias}，清除已保存的凭据和隔离运行的作业绑定。`
      : `将 ${alias} 从已保存账号中移除，保留 ~/.codex 当前登录。`;
  const items: MenuEntry[] = [
    item("verify", "验证可用性", VERIFY_DESCRIPTION[provider], () => void verify()),
    item("rename", "重命名", renameDescription, () => { draft.current = alias; setAliasInvalid(null); setFailure(null); setMode("rename"); }),
    item("remove", "移除", removeDescription, () => { setFailure(null); setMode("remove"); }),
    ...(extraItems ?? []),
  ];

  const renaming = mode === "rename";

  return (
    <>
      <Menu label={`更多账号操作：${alias}`} items={items} />
      {actionNotice === null ? null : (
        <VerifyActionNotice url={actionNotice.url} email={actionNotice.email}
          onNote={onNote} onDismiss={dismiss} />
      )}
      {mode === null ? null : (
        <Dialog canClose={!busy}
          title={renaming ? "重命名账号" : "移除账号"}
          width="sm"
          onClose={() => setMode(null)}
          footer={
            <>
              <Button variant="ghost" disabled={busy} onClick={() => setMode(null)}>取消</Button>
              <Button
                variant={renaming ? "secondary" : "danger"}
                onClick={confirm}
                {...(busy ? { disabledReason: renaming ? "正在保存…" : "正在移除…" } : blocked ? { disabledReason: blocked } : {})}
              >
                {renaming ? "保存" : "移除"}
              </Button>
            </>
          }
        >
          {renaming ? (
            <>
              <label htmlFor={fieldId} className="field-hint">新的账号别名</label>
              <input
                id={fieldId}
                ref={inputRef}
                className="field-input"
                name="alias"
                autoComplete="off"
                defaultValue={alias} disabled={busy} autoFocus
                onKeyDown={e => { if (e.key === "Enter" && !busy && !e.nativeEvent.isComposing) confirm(); }}
                aria-invalid={fieldError === null ? undefined : true}
                aria-describedby={fieldError === null ? hintId : errorId}
                onChange={(event) => {
                  draft.current = event.target.value;
                  setAliasInvalid(null);
                }}
                onBlur={(event) => setAliasInvalid(loginAliasError(event.target.value, scope, node.os_hint))}
              />
              <p id={hintId} className="field-hint">{scope === "headless" ? HEADLESS_ALIAS_HINT : ALIAS_HINT}</p>
            </>
          ) : (
            <p>{removeDescription}</p>
          )}
          {renaming ? (
            <p id={errorId} className="field-error" role="alert">{fieldError ?? ""}</p>
          ) : failure === null ? null : (
            <p className="field-error" role="alert">{failure.title}</p>
          )}
        </Dialog>
      )}
    </>
  );
}
