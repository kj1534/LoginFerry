import { useState } from "react";
import { installSource } from "../lib/api";
import { osLabel } from "../lib/view";
import type { ManagedNode, ProbeCandidateResult } from "../lib/types";
import { getNodeLock } from "../state/useNodeLock";
import { Button, Dialog } from "../ui";
import { checkCandidate, installCandidate } from "./installCandidate";

type Item = {
  node: ManagedNode;
  probe?: ProbeCandidateResult;
  source?: string;
  status: "checking" | "ready" | "failed" | "running" | "installed";
  note: string;
};

async function inspect(node: ManagedNode): Promise<Item> {
  const fail = (note: string): Item => ({ node, status: "failed", note });
  if (!node.enabled || getNodeLock(node.id)) return fail("设备已停用或正在执行其他操作");
  try {
    const probe = await checkCandidate(node, node);
    if (!probe.ok || !probe.os || !probe.arch) return fail("无法核对系统和架构，请检查连接");
    const source = await installSource(probe.os, probe.arch);
    if (!source) return fail("没有匹配的安装包，请检查发布仓库");
    return { node, probe, source, status: "ready", note: [osLabel(probe.os), probe.arch, probe.acct_version || "未安装", source].join(" · ") };
  } catch {
    return fail("未通过设备检查，请刷新状态后再试");
  }
}

export function BatchUpgrade({ nodes }: { nodes: ManagedNode[] }) {
  const [selected, setSelected] = useState<string[]>([]);
  const [items, setItems] = useState<Item[]>([]);
  const [busy, setBusy] = useState(false);
  const [finished, setFinished] = useState(false);
  const enabled = nodes.filter(node => node.enabled);
  const targets = enabled.filter(node => selected.includes(node.id));
  const ready = items.filter(item => item.status === "ready");
  const failed = items.filter(item => item.status === "failed");
  function replace(next: Item) {
    setItems(list => list.map(item => item.node.id === next.node.id ? next : item));
  }
  async function prepare(list: ManagedNode[]) {
    if (busy) return;
    setFinished(false);
    setBusy(true);
    setItems(list.map(node => ({ node, note: "正在检查连接和安装包…", status: "checking" })));
    try { for (const node of list) replace(await inspect(node)); }
    finally { setBusy(false); }
  }
  async function install() {
    if (busy) return;
    setBusy(true);
    try {
      for (const item of ready) {
        replace({ ...item, status: "running", note: "正在安装并复查…" });
        const latest = await inspect(item.node);
        if (!latest.probe || !item.probe || latest.source !== item.source ||
            latest.probe.os !== item.probe.os || latest.probe.arch !== item.probe.arch) {
          replace({ ...item, status: "failed", note: "连接或安装来源发生变化，请重新检查" });
          continue;
        }
        try {
          const result = await installCandidate(latest.probe, item.node);
          replace({ ...item, status: "installed", note: "已复查 " + (result.version ?? "acct") + " · " + result.installed_path });
        } catch {
          replace({ ...item, status: "failed", note: "未确认安装结果，请检查设备连接和程序路径" });
        }
      }
    } finally { setBusy(false); setFinished(true); }
  }
  return <section className="settings-section">
    <div className="setting-row">
      <h2>批量更新 acct</h2>
      <Button disabled={!targets.length || busy} onClick={() => void prepare(targets)}>检查所选设备（{targets.length}）</Button>
    </div>
    <p className="field-hint">选择要更新的设备。先检查连接、系统和安装来源，确认后才会逐台执行。</p>
    <div role="group" aria-label="选择更新设备" className="inline-actions">
      {enabled.map(node => <label key={node.id}>
        <input type="checkbox" name="batch_node" value={node.id} checked={selected.includes(node.id)}
          onChange={e => setSelected(e.target.checked ? [...selected, node.id] : selected.filter(id => id !== node.id))} />
        {node.name}{node.os_hint === "wsl-windows" ? "（经 WSL 管理 Windows）" : ""}
      </label>)}
      {!enabled.length && <span>当前没有已启用的设备。</span>}
    </div>
    {!!items.length && <Dialog title={finished ? "更新结果" : "确认更新 acct"} width="md" canClose={!busy}
      onClose={() => setItems([])} footer={<>
        <Button disabled={busy} onClick={() => setItems([])}>{finished ? "完成" : "取消"}</Button>
        {!!failed.length && !ready.length && <Button disabled={busy} onClick={() => void prepare(failed.map(item => item.node))}>重新检查失败项</Button>}
        {!!ready.length && <Button variant="primary" disabled={busy} onClick={() => void install()}>确认更新 {ready.length} 台</Button>}
      </>}>
      {!finished && <p>只更新通过检查的设备。将替换用户目录中的 acct，并把该设备改为使用新路径。请先结束正在运行的任务。</p>}
      <div role="status" className="form-stack">
        {items.map(item => <div key={item.node.id}>
          <strong>{item.node.name}</strong>
          <p className={item.status === "failed" ? "field-error" : "field-hint"}>{item.note}</p>
        </div>)}
      </div>
    </Dialog>}
  </section>;
}
