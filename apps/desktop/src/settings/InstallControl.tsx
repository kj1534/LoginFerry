import { useEffect, useState } from "react";
import { installSource } from "../lib/api";
import type { InstallAcctResult, ManagedNode, ProbeCandidateResult } from "../lib/types";
import { mapInstallError } from "../copy/errorCopy";
import { endpointLabel } from "../copy/glossary";
import { Button, Dialog } from "../ui";
import { installCandidate } from "./installCandidate";

interface InstallProps {
  result: ProbeCandidateResult;
  managed?: ManagedNode;
  disabled?: boolean;
  onInstalled: (result: InstallAcctResult) => void;
  onBusy?: (busy: boolean) => void;
}

/** 所有入口先确认可用来源、平台与地址，安装后由调用方接收设备复查结果。 */
export function InstallControl({ result, managed, disabled, onInstalled, onBusy }: InstallProps) {
  const { candidate, os, arch } = result;
  const [source, setSource] = useState<string | null>();
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const action = result.acct_available ? "更新 acct" : "安装 acct";
  useEffect(() => {
    let current = true;
    setSource(undefined);
    setError("");
    if (!os || !arch) { setSource(null); return; }
    void installSource(os, arch).then(value => { if (current) setSource(value); }, () => { if (current) setSource(null); });
    return () => { current = false; };
  }, [os, arch, result]);

  const install = async () => {
    setBusy(true);
    onBusy?.(true);
    try {
      const installed = await installCandidate(result, managed);
      setConfirm(false);
      onInstalled(installed);
    } catch (e) {
      const failure = mapInstallError(e);
      setError(failure.title + "。" + failure.nextAction);
    } finally {
      setBusy(false);
      onBusy?.(false);
    }
  };
  if (source === undefined) return <span className="quiet" role="status">正在检查安装包…</span>;
  if (!source) return <span className="field-hint">{!os || !arch ? "请重新检查系统和架构。"
    : "无匹配安装包。可指定已有程序路径，或在桌面偏好中设置发布仓库。"}</span>;

  return <>
    <Button size="sm" variant="secondary" disabled={disabled || busy} onClick={() => { setError(""); setConfirm(true); }}>
      {busy ? "安装中…" : action}
    </Button>
    {confirm && <Dialog title={action} width="md" canClose={!busy} onClose={() => setConfirm(false)}
      footer={<>
        <Button onClick={() => setConfirm(false)} disabled={busy}>取消</Button>
        <Button variant="primary" disabled={busy} onClick={() => void install()}>{busy ? "安装中…" : error ? "重试安装" : "确认安装"}</Button>
      </>}>
      <p>将在 <strong>{candidate.name}</strong> 的用户目录内安装 acct，替换该目录下的旧版本。</p>
      <p className="quiet">{endpointLabel(candidate.target)} · {os} · {arch}</p>
      <p>{source}</p>
      {managed && <p>安装成功后，这台设备会改用新程序路径。</p>}
      {error && <p className="field-error" role="alert">{error}</p>}
    </Dialog>}
  </>;
}
