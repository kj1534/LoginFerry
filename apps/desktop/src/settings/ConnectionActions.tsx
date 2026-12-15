import { useEffect, useState } from "react";
import { Button, InlineNotice } from "../ui";
import type { ManagedNode, NodeSnapshot, ProbeCandidateResult } from "../lib/types";
import { checkCandidate } from "./installCandidate";
import { InstallControl } from "./InstallControl";

interface Props {
  node: ManagedNode;
  snapshot: NodeSnapshot | undefined;
  onEdit: () => void;
  onRetry: () => void;
  busy: boolean;
  upgrade?: boolean;
}

export function ConnectionActions({ node, snapshot, onEdit, onRetry, busy, upgrade }: Props) {
  const state = snapshot?.connectivity.state ?? "unreachable";
  const component = state === "missing_acct" || state === "acct_error" || !!upgrade;
  const [result, setResult] = useState<ProbeCandidateResult | null>(null);
  const [installing, setInstalling] = useState(false);

  useEffect(() => {
    let current = true;
    setResult(null);
    if (!component || busy) return;
    const { id, name, target } = node;
    void checkCandidate({ id, name, target }, node).then(probe => {
      if (current && probe.ok) setResult(probe);
    }, () => undefined);
    return () => { current = false; };
  }, [node, snapshot, component, busy]);

  const message = snapshot?.refreshError ? "设备读取失败，当前显示上次记录。"
    : upgrade ? "此设备的 acct 版本较旧，更新后可单独查额度。"
    : state === "missing_acct" ? "未找到账号管理组件。"
    : state === "acct_error" ? "账号管理组件无法运行。"
    : node.os_hint === "wsl-windows" ? "请确认 SSH 登录的 WSL 可以启动 Windows PowerShell，或改用 Windows SSH。"
    : "无法连接，请检查设备地址和网络。";

  return <InlineNotice tone="warn" className="connection-actions" action={<>
    {component && result && <InstallControl result={result} managed={node} onBusy={setInstalling}
      onInstalled={() => setResult(null)} />}
    <Button size="sm" variant="ghost" disabled={installing} onClick={onEdit}>{component ? "指定已有路径" : "编辑设备"}</Button>
    <Button size="sm" disabled={busy || installing} onClick={onRetry}>{busy ? "检查中…" : "重试"}</Button>
  </>}>{message}</InlineNotice>;
}
