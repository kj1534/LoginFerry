import { useEffect, useRef, useState } from "react";
import { formatLocalTime } from "../lib/format";
import { ipcCall } from "../lib/ipc";
import type { AccountProvider, ManagedNode, NodeCallOutcome } from "../lib/types";
import { snapshotStore } from "../state/snapshotStore";
import { useNodeLock } from "../state/useNodeLock";
import { Button, Dialog } from "../ui";

type Listing = { directory: string; files: { name: string; bytes: number; modified_at: string }[] };
type Backup = { name: string; provider: AccountProvider; created_at: string; accounts: number; restored: number; skipped: number };
type Action = { action: "create"; provider: AccountProvider } | { action: "check"; name: string }
  | { action: "restore"; checked: Backup };

function BackupDialog({ node, initial, close, complete }: {
  node: ManagedNode; initial: Action; close: () => void; complete: (message: string) => void;
}) {
  const lock = useNodeLock(node.id);
  const [request, setRequest] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const pass = useRef<HTMLInputElement>(null);
  const repeat = useRef<HTMLInputElement>(null);
  const create = request.action === "create";
  const checked = request.action === "restore" ? request.checked : null;
  const action = create ? "创建加密备份" : checked ? "恢复缺失账号" : "校验备份";

  async function submit() {
    if (!pass.current || busy || lock.busyReason) return;
    const passphrase = pass.current.value;
    const bytes = new TextEncoder().encode(passphrase).length;
    if (bytes < 12 || bytes > 1024 || /[\r\n]/.test(passphrase)) {
      setError("请输入 12 到 1024 个 UTF-8 字节的口令，不能包含换行。");
      return;
    }
    if (create && repeat.current?.value !== passphrase) { setError("两次输入的口令不一致。"); return; }
    setError("");
    setBusy(true);
    try {
      const result = await lock.runWithLock(action, () => ipcCall<NodeCallOutcome<Backup>>("backup_action", {
        expected_node: node, request, passphrase,
      }));
      const item = result.data;
      if (!result.ok || !item || (request.action === "check" && item.name !== request.name)
          || (checked && item.name !== checked.name)) throw Error();
      snapshotStore.bumpOperationsVersion();
      if (request.action === "check") {
        setRequest({ action: "restore", checked: item });
        return;
      }
      if (checked) void snapshotStore.refreshNodeState(node.id);
      complete(create ? "已创建 " + item.name + "，包含 " + item.accounts + " 份凭据。"
        : "已恢复 " + item.restored + " 份，跳过 " + item.skipped + " 份。当前登录保持不变。");
    } catch {
      setError(create ? "未能创建备份，请检查本机 acct 版本和目录写入权限。"
        : checked ? "无法确认恢复结果，请关闭后刷新本机账号，再重新校验备份。"
        : "校验失败，请核对文件和口令。");
    } finally { setBusy(false); }
  }

  return <Dialog title={action} onClose={close} canClose={!busy} footer={<>
    <Button disabled={busy} onClick={close}>{checked ? "只校验，不恢复" : "取消"}</Button>
    <Button variant="primary" disabled={busy || !!lock.busyReason || (!!checked && !!error)} onClick={() => void submit()}>
      {busy ? "正在处理…" : checked ? "确认恢复缺失账号" : action}
    </Button>
  </>}>
    {checked && <div className="form-stack">
      <p role="status">校验通过 · {checked.provider === "agy" ? "AGY" : "Codex"} · {checked.accounts} 份凭据</p>
      <p>{checked.name} · {formatLocalTime(checked.created_at)}</p>
      <p>仅恢复本机缺失的账号。已有账号、当前登录和桌面偏好会保留。</p>
    </div>}
    <div hidden={!!checked}>
      <div className="form-stack">
        {request.action === "check" && <p>{request.name}</p>}
        {create && <p>妥善保管口令，丢失后无法解密。应用不会保存口令。</p>}
        <label>备份口令<input type="password" name="backup_pass" ref={pass} autoComplete="new-password"
          className="field-input" disabled={busy} autoFocus /></label>
        {create && <label>再次输入口令<input type="password" name="backup_confirm" ref={repeat} autoComplete="new-password"
          className="field-input" disabled={busy} /></label>}
        <p className="field-hint">口令需 12 到 1024 个 UTF-8 字节，建议使用长随机口令。</p>
      </div>
    </div>
    {error && <p role="alert" className="field-error">{error}</p>}
  </Dialog>;
}

export function BackupSection({ node }: { node: ManagedNode }) {
  const [listing, setListing] = useState<Listing>();
  const [problem, setProblem] = useState("");
  const [message, setMessage] = useState("");
  const [request, setRequest] = useState<Action | null>(null);
  const [provider, setProvider] = useState<AccountProvider>("codex");
  const [refresh, setRefresh] = useState(0);
  const lock = useNodeLock(node.id);
  useEffect(() => {
    let active = true;
    setListing(undefined);
    setProblem("");
    ipcCall<NodeCallOutcome<Listing>>("backup_list", { expected_node: node }).then(r => {
      if (!r.ok || !r.data) throw Error();
      if (active) setListing(r.data);
    }).catch(() => { if (active) setProblem("无法读取备份目录。请确认本机 acct 已更新。"); });
    return () => { active = false; };
  }, [node, refresh]);
  const disabled = !listing || !!lock.busyReason;
  return <section className="settings-section backup-section">
    <div className="setting-row">
      <h2>本机账号备份</h2>
      <div className="inline-actions">
        <select className="field-select" value={provider} aria-label="备份的账号类型" disabled={disabled}
          onChange={e => setProvider(e.target.value as AccountProvider)}>
          <option value="codex">Codex</option><option value="agy">AGY</option>
        </select>
        <Button disabled={disabled} onClick={() => setRequest({ action: "create", provider })}>创建加密备份</Button>
      </div>
    </div>
    <p>跨机恢复时，将加密的 .acctbak 文件复制到目标机的备份目录，再刷新列表并校验。</p>
    <div className="setting-row">
      <span className="field-hint">{problem || listing?.directory || "正在读取备份目录…"}</span>
      <Button disabled={!!lock.busyReason || (!listing && !problem)} onClick={() => setRefresh(n => n + 1)}>刷新备份列表</Button>
    </div>
    {message && <p role="status">{message}</p>}
    {listing && !listing.files.length && <p className="field-hint">本机还没有备份。</p>}
    {listing?.files.map(file => <div className="setting-row" key={file.name}>
      <div><strong>{file.name}</strong><p className="field-hint">{formatLocalTime(file.modified_at)} · {Math.ceil(file.bytes / 1024)} KB</p></div>
      <Button disabled={disabled} onClick={() => setRequest({ action: "check", name: file.name })}>校验与恢复</Button>
    </div>)}
    {request && <BackupDialog node={node} initial={request} close={() => setRequest(null)}
      complete={text => { setMessage(text); setRequest(null); setRefresh(n => n + 1); }} />}
  </section>;
}
