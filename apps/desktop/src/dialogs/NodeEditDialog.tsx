import { connectionKey, nodeKey, targetKey } from "../state/snapshotMerge";
// 纳管设备的编辑弹窗：新建或修改一台设备，保存后直接用后端返回的列表刷新状态。
// 校验只在失焦与提交时发生；提交失败时汇总说明落在预挂载的 `role="alert"` 容器里。

import { useEffect, useId, useRef, useState } from "react";

import type { UiError } from "../copy/errorCopy";
import { mapRuntimeError } from "../copy/errorCopy";
import { discoverNodes, listNodes, upsertNode } from "../lib/api";
import type { DiscoveryCandidate, ManagedNode, NodeTarget, ProbeCandidateResult } from "../lib/types";
import { snapshotStore } from "../state/snapshotStore";
import { withNodeLock } from "../state/useNodeLock";
import { InstallControl } from "../settings/InstallControl";
import { needsAcct, statusOf } from "../settings/discoveryStatus";
import { Button, Dialog, ErrorBlock, SegmentedRadio } from "../ui";
import { NodeEditField as Field } from "./NodeEditTargetFields";

type TargetKind = NodeTarget["kind"];

const KIND_OPTIONS: ReadonlyArray<{ value: TargetKind; label: string }> = [
  { value: "local", label: "本机" },
  { value: "wsl", label: "WSL" },
  { value: "ssh", label: "SSH" },
];

export type NodeEditDialogProps = {
  /** 传入已有设备表示编辑，`null` 表示新建。 */
  node: ManagedNode | null;
  initialProbe?: ProbeCandidateResult;
  nodes: readonly ManagedNode[];
  onClose: () => void;
  /** 保存成功后的设备 id。 */
  onSaved: (nodeId: string) => void;
};

export { newNodeId, findNodeIdCollision, findTargetCollision } from "./nodeTargets";
import { targetOf, newNodeId, findNodeIdCollision, findTargetCollision } from "./nodeTargets";

export function NodeEditDialog({ node, nodes, initialProbe, onClose, onSaved }: NodeEditDialogProps) {
  const initial = node ?? initialProbe?.candidate;
  const [system, setSystem] = useState(node?.os_hint ?? initialProbe?.os ?? "");
  const [name, setName] = useState(initial?.name ?? "");
  const [kind, setKind] = useState<TargetKind>(initial?.target.kind ?? (nodes.some(n => n.target.kind === "local") ? "ssh" : "local"));
  const [host, setHost] = useState(initial?.target.kind === "ssh" ? initial.target.host : "");
  const [distribution, setDistribution] = useState(
    initial?.target.kind === "wsl" ? initial.target.distribution : "",
  );
  const [user, setUser] = useState(
    initial?.target.kind === "ssh" || initial?.target.kind === "wsl" ? (initial.target.user ?? "") : "",
  );
  const [acctBin, setAcctBin] = useState(node?.acct_bin ?? "");
  const [group, setGroup] = useState(node?.group ?? "");
  const [enabled, setEnabled] = useState(node?.enabled ?? true);
  const [problems, setProblems] = useState<Record<string, string>>({});
  const [failure, setFailure] = useState<UiError | null>(null);
  const [busy, setBusy] = useState(false);
  const [installing, setInstalling] = useState(false);
  const [probe, setProbe] = useState<ProbeCandidateResult | null>(null);
  const [installed, setInstalled] = useState(false);
  const working = busy || installing;
  const [submitted, setSubmitted] = useState(false);
  const [saveCollision, setSaveCollision] = useState<ManagedNode | null>(null);
  const [discoveryFailed, setDiscoveryFailed] = useState(false);
  const [candidates, setCandidates] = useState<DiscoveryCandidate[]>([]);
  const ids = { name: useId(), host: useId(), distro: useId(), user: useId(), bin: useId(), group: useId() };
  const refs = {
    name: useRef<HTMLInputElement | null>(null), host: useRef<HTMLInputElement | null>(null),
    distro: useRef<HTMLInputElement | null>(null), user: useRef<HTMLInputElement | null>(null),
    bin: useRef<HTMLInputElement | null>(null), group: useRef<HTMLInputElement | null>(null),
  };

  useEffect(() => {
    if (node || kind === "local") return;
    let cancelled = false;
    void discoverNodes().then((found) => {
      if (!cancelled) setCandidates(found);
    }, () => { if (!cancelled) setDiscoveryFailed(true); });
    return () => { cancelled = true; };
  }, [kind, node]);

  const suggestions = candidates.flatMap(({ target }) => {
    if (kind === "ssh" && target.kind === "ssh") return [target.host];
    if (kind === "wsl" && target.kind === "wsl") return [target.distribution];
    return [];
  });
  const check = (key: string, value: string, message: string) =>
    setProblems((current) => ({ ...current, [key]: value.trim() === "" ? message : "" }));

  const visible = kind === "ssh" ? ["name", "host"] : kind === "wsl" ? ["name", "distribution"] : ["name"];
  const missing = visible.map((key) => problems[key]).filter((text) => text !== undefined && text !== "");
  const summary = missing.length === 0 ? null : `还有 ${missing.length} 项要补：${missing.join("；")}`;

  const target = targetOf(kind, host, distribution, user);
  const os = kind === "ssh" ? system : kind === "local" ? "windows" : "linux";
  const id = node?.id ?? newNodeId(target, os);
  const existing = findNodeIdCollision(nodes, id, node?.id) ?? findTargetCollision(nodes, target, node?.id, os);
  const collision = existing ?? (saveCollision?.id === id ? saveCollision : undefined);

  const checking = !node || targetKey(node.target) !== targetKey(target) || (node.os_hint ?? "") !== os ||
    (node.acct_bin ?? "") !== acctBin.trim() || (!node.enabled && enabled);
  const rejected = probe && probe.candidate.id === id && targetKey(probe.candidate.target) === targetKey(target)
    ? { candidate: probe.candidate, result: probe } : null;

  const save = async () => {
    setSubmitted(true);
    setProbe(null);
    setInstalled(false);
    setFailure(null);
    setSaveCollision(null);
    if (existing !== undefined) return;
    const found: Record<string, string> = {};
    if (name.trim() === "") found["name"] = "请填写设备名";
    if (kind === "ssh" && host.trim() === "") found["host"] = "请填写 SSH 主机地址";
    if (kind === "wsl" && distribution.trim() === "") found["distribution"] = "请填写 WSL 发行版名称";
    setProblems(found);
    if (Object.keys(found).length > 0) {
      const first = found["name"] !== undefined ? refs.name
        : found["host"] !== undefined ? refs.host : refs.distro;
      first.current?.focus();
      return;
    }
    const bin = acctBin.trim();
    const team = group.trim();
    const draft: ManagedNode = {
      id, name: name.trim(), target, enabled,
      ...(os ? { os_hint: os } : {}),
      ...(bin === "" ? {} : { acct_bin: bin }),
      ...(team === "" ? {} : { group: team }),
    };
    setBusy(true);
    try {
      await withNodeLock(id, "更新设备配置", () => snapshotStore.mutateRoster(async apply => {
        const latest = await listNodes();
        const original = latest.find(item => item.id === id);
        if (node && (!original || nodeKey(node) !== nodeKey(original))) {
          throw new Error("设备已更改或移除。请刷新设备列表后重新编辑。");
        }
        const duplicate = findNodeIdCollision(latest, id, node?.id) ?? findTargetCollision(latest, target, node?.id, os);
        if (duplicate) { setSaveCollision(duplicate); return; }
        const result = await upsertNode(draft);
        if (result.rejected_probe) { setProbe(result.rejected_probe); return; }
        const saved = result.nodes.find(n => n.id === id);
        if (!saved || targetKey(saved.target) !== targetKey(target)) throw new Error("未确认保存结果，请重试。");
        apply(result);
        if (saved.enabled && (!node || !node.enabled || connectionKey(node) !== connectionKey(saved))) {
          void snapshotStore.refreshNodeState(id);
        }
        onSaved(id);
      }));
    } catch (error) {
      setFailure(mapRuntimeError(error, "设备配置没有保存成功"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog canClose={!working}
      title={node === null ? "添加设备" : "编辑设备"}
      width="md"
      onClose={onClose}
      footer={
        <>
          <Button variant="secondary" disabled={working} onClick={onClose}>取消</Button>
          <Button variant="primary" onClick={() => void save()} disabled={working}>
            {busy ? (checking ? "检查中…" : "保存中…") : rejected ? "重新检查" : !node ? "检查并添加" : checking ? "检查并保存" : "保存"}
          </Button>
        </>
      }
    >
      {rejected && <div className="check-feedback" role="alert">
        <span>{os === "wsl-windows" && (!rejected.result.ok || rejected.result.os !== os)
          ? "无法确认 Windows 互操作。请确认 SSH 登录的 WSL 可以启动 Windows PowerShell，或直接连接 Windows SSH。"
          : statusOf(rejected, false).text}</span>
        {needsAcct(rejected) && (os !== "wsl-windows" || rejected.result.os === os) && <InstallControl result={rejected.result} onBusy={setInstalling}
          onInstalled={result => {
            setAcctBin(result.installed_path);
            setProbe(null);
            setInstalled(true);
          }} />}
        {(needsAcct(rejected) || rejected.result.connectivity?.state === "acct_error") &&
          <Button variant="ghost" size="sm" disabled={working} onClick={() => refs.bin.current?.focus()}>指定已有路径</Button>}
      </div>}
      {installed && <p role="status" className="installed-ok">已安装并填入路径。请检查后保存设备。</p>}
      <fieldset disabled={working} className="form-stack node-form"
        onChange={() => { setSubmitted(false); setSaveCollision(null); setProbe(null); setInstalled(false); }}>
        {discoveryFailed && <p className="field-hint">没能读取候选设备，可以手动填写连接信息。</p>}
        <Field id={ids.name} name="name" label="设备名" value={name} placeholder="例如 办公室 WSL"
          error={problems["name"] || null} inputRef={refs.name} onChange={setName}
          onValidate={(value) => check("name", value, "请填写设备名")} />
        <SegmentedRadio label="连接方式" value={kind} options={KIND_OPTIONS} onChange={next => { setKind(next); setSystem(""); setProbe(null); setInstalled(false); setAcctBin(""); }} />
        {kind === "ssh" ? (<>
          <Field id={ids.host} name="host" label="SSH 主机" value={host} placeholder="例如 a3.internal"
            error={problems["host"] || null} inputRef={refs.host} onChange={setHost}
            onValidate={(value) => check("host", value, "请填写 SSH 主机地址")}
            suggestions={{ label: "选择已发现的 SSH 主机", values: suggestions }} />
          <div className="ssh-system">
            <label>远端系统
              <select className="field-select" name="os_hint" value={system} onChange={e => { setSystem(e.target.value); setAcctBin(""); }}>
                <option value="">自动识别</option>
                <option value="windows">Windows</option>
                <option value="linux">Linux / WSL</option>
                <option value="wsl-windows">通过 WSL 管理 Windows</option>
              </select>
            </label>
            <span className="field-hint">{system === "wsl-windows" ? "SSH 连接 WSL，再调用宿主机的 acct.exe。须启用 WSL 互操作，可与 Linux 设备分别保存。" : system === "windows" ? "直接连接 Windows SSH，管理该 Windows 用户下的账号。" : "选择登录后实际运行 acct 的系统。"}</span>
          </div>
        </>
        ) : null}
        {kind === "wsl" ? (
          <Field id={ids.distro} name="distribution" label="WSL 发行版" value={distribution}
            placeholder="例如 Ubuntu" error={problems["distribution"] || null}
            inputRef={refs.distro} onChange={setDistribution}
            onValidate={(value) => check("distribution", value, "请填写 WSL 发行版名称")}
            suggestions={{ label: "选择已发现的 WSL 发行版", values: suggestions }} />
        ) : null}
        {kind === "local" ? null : (
          <Field id={ids.user} name="user" label="登录用户（可不填）" value={user}
            placeholder="留空就用默认用户" error={null} inputRef={refs.user} onChange={setUser} />
        )}
        <Field id={ids.bin} name="acct_bin" label="acct 程序路径（可不填）" value={acctBin}
          placeholder={os === "windows" || os === "wsl-windows" ? "例如 C:\\Tools\\acct.exe" : "留空自动查找"} error={null} inputRef={refs.bin} onChange={setAcctBin} autoFocus={!!initialProbe} />
        <Field id={ids.group} name="group" label="分组（可不填）" value={group}
          placeholder="例如 办公室" error={null} inputRef={refs.group} onChange={setGroup} />
        <label style={{ display: "flex", alignItems: "center", gap: "var(--sp-2)" }}>
          <input type="checkbox" checked={enabled}
            onChange={(event) => setEnabled(event.target.checked)} />
          启用这台设备
        </label>
        <div role="alert" hidden={!failure && !(submitted && (collision || summary))}>
          {!submitted || collision === undefined ? null : (
            <p className="field-error">这台设备已在列表中（{collision.name}），请关闭后在列表里直接编辑它，避免覆盖原配置。</p>
          )}
          {!submitted || summary === null ? null : <p className="field-error tabular-nums">{summary}</p>}
          {failure === null ? null : (
            <ErrorBlock title={failure.title} nextAction={failure.nextAction} detail={failure.detail} />
          )}
        </div>
      </fieldset>
    </Dialog>
  );
}
