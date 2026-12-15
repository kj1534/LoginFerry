// 添加账号弹窗：先选供应商与作用域，再选登录或导入。
//
// 打开瞬间不出现任何红黄校验提示：别名只在失焦或提交时校验，
// 说明文字与报错都落在预挂载的说明容器里。

import { useState } from "react";

import { useNodeLock } from "../state/useNodeLock";
import { connectionKey } from "../state/snapshotMerge";
import { SaveCurrentLoginDialog } from "./SaveCurrentLoginDialog";
import { isAccountsList } from "../lib/types";
import { deviceActionReason } from "../lib/connectivity";
import type { AccountProvider, AccountScope, ManagedNode, NodeSnapshot } from "../lib/types";
import { accountsFor } from "../lib/view";
import { Button, Dialog, SegmentedRadio } from "../ui";
import { AddAccountImportPane } from "./AddAccountImportPane";
import { AddAccountLoginPane } from "./AddAccountLoginPane";

type AddMode = "login" | "import" | "save";

const MODE_OPTIONS: ReadonlyArray<{ value: AddMode; label: string }> = [
  { value: "login", label: "登录账号" },
  { value: "save", label: "保存当前登录" },
  { value: "import", label: "从文件导入" },
];

const PROVIDER_OPTIONS: ReadonlyArray<{ value: AccountProvider; label: string }> = [
  { value: "codex", label: "Codex" },
  { value: "agy", label: "AGY" },
];

const SCOPE_OPTIONS: ReadonlyArray<{ value: AccountScope; label: string }> = [
  { value: "desktop", label: "共用登录" },
  { value: "headless", label: "隔离运行槽" },
];

export type AddAccountDialogProps = {
  node: ManagedNode;
  /** 该设备上已有的账号别名，作为「有没有新增账号」的基线。 */
  snapshot: NodeSnapshot | undefined;
  defaultScope?: AccountScope;
  defaultProvider?: AccountProvider;
  onClose: () => void;
  /** 账号确实加上了以后调用，用于刷新该设备。 */
  onAdded?: (nodeId: string) => void;
};

export function AddAccountDialog({
  node,
  snapshot,
  defaultScope = "desktop",
  defaultProvider = "codex",
  onClose,
  onAdded,
}: AddAccountDialogProps) {
  const [provider, setProvider] = useState<AccountProvider>(defaultProvider);
  const [scope, setScope] = useState<AccountScope>(defaultScope);
  const [mode, setMode] = useState<AddMode>("login");
  const [browserPending, setBrowserPending] = useState(false);

  const lock = useNodeLock(node.id);
  const busy = lock.busyReason !== null;
  const blocked = deviceActionReason(snapshot) ?? lock.busyReason;
  const activeScope = provider === "codex" ? scope : null;
  const finish = () => {
    onAdded?.(node.id);
    onClose();
  };

  return (
    <Dialog canClose={!busy}
      title="添加账号"
      width="lg"
      onClose={onClose}
      footer={
        <Button variant="secondary" disabled={busy && !browserPending} onClick={onClose}>
          {browserPending ? "转到后台等待" : "取消"}
        </Button>
      }
    >
      <fieldset className="form-stack" disabled={busy}>
        <div style={{ display: "flex", gap: "var(--sp-3)", flexWrap: "wrap" }}>
          <SegmentedRadio label="供应商" value={provider}
            options={PROVIDER_OPTIONS} onChange={setProvider} />
          {provider === "codex" && mode === "login" ? (
            <SegmentedRadio label="Codex 作用域" value={scope}
              options={SCOPE_OPTIONS} onChange={setScope} />
          ) : null}
        </div>
        <SegmentedRadio label="添加方式" value={mode} options={MODE_OPTIONS} onChange={setMode} />
        {mode === "save" && <SaveCurrentLoginDialog inline key={provider} node={node} provider={provider}
          disabledReason={blocked} onClose={onClose} onSaved={async () => onAdded?.(node.id)} />}
        {mode === "login" ? (
          <AddAccountLoginPane key={provider + scope} connection={connectionKey(node)}
            trusted={!!snapshot?.accounts.ok && !!snapshot.accounts.data && isAccountsList(snapshot.accounts.data)}
            disabledReason={blocked} node={node} provider={provider} scope={activeScope}
            onBrowserPending={setBrowserPending}
            os={snapshot?.host?.os ?? node.os_hint}
            baselineAliases={accountsFor(snapshot?.accounts.data, provider)
              .filter((account) => account.scope === activeScope).map((account) => account.alias)} onOpened={onClose} />
        ) : null}
        {mode === "import" && provider === "codex" && <p className="field-hint">导入范围由文件路径决定。隔离运行槽目录内的文件导入对应槽位，其他路径导入共用账号。</p>}
        {mode === "import" ? (
          <AddAccountImportPane key={provider} nodeId={node.id} target={node.target} provider={provider}
            disabledReason={deviceActionReason(snapshot)}
            onImported={finish} />
        ) : null}
      </fieldset>
    </Dialog>
  );
}
