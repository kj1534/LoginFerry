import { useDeferredValue, useState } from "react";
import { NodeEditDialog } from "../dialogs/NodeEditDialog";
import { endpointLabel } from "../copy/glossary";
import { osLabel } from "../lib/view";
import type { DiscoveryCandidate, ManagedNode, ProbeCandidateResult } from "../lib/types";
import { snapshotStore } from "../state/snapshotStore";
import { targetKey } from "../state/snapshotMerge";
import { Button, SegmentedRadio } from "../ui";
import { hasSupportedHarness, isImportable, needsAcct, statusOf } from "./discoveryStatus";
import { InstallControl } from "./InstallControl";
import { checkCandidate } from "./installCandidate";

export { isImportable } from "./discoveryStatus";
export interface DiscoveryRow {
  candidate: DiscoveryCandidate;
  result: ProbeCandidateResult | null;
}
type Filter = "usable" | "config" | "all";

export interface DiscoveryResultsProps {
  rows: DiscoveryRow[];
  nodes: ManagedNode[];
  selected: ReadonlySet<string>;
  managed: ReadonlySet<string>;
  importing: boolean;
  importCount: number;
  onToggle: (id: string) => void;
  onBusy: (id: string, busy: boolean) => void;
  onChecked: (result: ProbeCandidateResult, candidate: DiscoveryCandidate) => void;
  onImport: () => void;
}

function CandidateRow({ row, props }: { row: DiscoveryRow; props: DiscoveryResultsProps }) {
  const { candidate, result } = row;
  const [checking, setChecking] = useState(false);
  const [editing, setEditing] = useState<"windows" | "device" | null>(null);
  const [error, setError] = useState(false);
  const managedNode = props.nodes.find(n => n.os_hint !== "wsl-windows" && targetKey(n.target) === targetKey(candidate.target));
  const bridge = props.nodes.find(n => n.os_hint === "wsl-windows" && targetKey(n.target) === targetKey(candidate.target));
  const already = props.managed.has(candidate.id) || !!managedNode;
  const status = statusOf(row, already);
  const checked = props.selected.has(candidate.id);
  const selectable = !already && isImportable(row);
  const endpoint = endpointLabel(candidate.target);
  const again = async (managed = managedNode) => {
    setChecking(true);
    setError(false);
    props.onBusy(candidate.id, true);
    try {
      props.onChecked(await checkCandidate(candidate, managed), candidate);
    } catch {
      setError(true);
    } finally {
      props.onBusy(candidate.id, false);
      setChecking(false);
    }
  };
  return <tr aria-selected={checked || undefined} className={props.rows.length > 50 ? "virtual-row" : undefined}
    style={{ cursor: selectable ? "pointer" : "default" }}
    onClick={event => {
      if (selectable && !(event.target as HTMLElement).closest("button, a, input, select, label, dialog")) props.onToggle(candidate.id);
    }}>
    <td><input type="checkbox" checked={checked} disabled={!selectable} aria-label={"选择 " + candidate.name}
      onChange={() => props.onToggle(candidate.id)} /></td>
    <td>
      <div className="truncate" title={candidate.name}>{candidate.name}</div>
      {endpoint !== candidate.name && <div className="quiet truncate" title={endpoint}>{endpoint}</div>}
    </td>
    <td>{osLabel(result?.os ?? null)}</td>
    <td>
      <div className="discovery-actions">
        <span role="status" className={status.warn || error ? "warn" : ""}>{checking ? "检查中…" : error ? "检查失败" : status.text}</span>
        {result && needsAcct(row) && <InstallControl result={result} disabled={checking} {...(managedNode ? { managed: managedNode } : {})}
          onBusy={busy => props.onBusy(candidate.id, busy)}
          onInstalled={installed => props.onChecked(installed.probe, candidate)} />}
        {result && (needsAcct(row) || result.connectivity?.state === "acct_error" || result.connectivity?.state === "unreachable") && <>
          <Button size="sm" variant="ghost" disabled={checking || props.importing} onClick={() => setEditing("device")}>
            {result.connectivity?.state === "unreachable" ? "编辑连接" : "指定已有路径"}
          </Button>
        </>}
        {result && candidate.target.kind === "ssh" && (result.os === "linux" || result.os === "wsl") && !bridge &&
          <Button size="sm" variant="ghost" disabled={checking || props.importing} onClick={() => setEditing("windows")}>另存为 Windows</Button>}
        {result && editing && <NodeEditDialog node={editing === "windows" ? null : managedNode ?? null}
          initialProbe={editing === "windows" ? { ...result, os: "wsl-windows", candidate: { ...candidate, name: candidate.name + " · Windows" } } : result}
          nodes={props.nodes} onClose={() => setEditing(null)} onSaved={id => {
            setEditing(null);
            if (editing !== "windows") void again(snapshotStore.getState().nodes.find(n => n.id === id));
          }} />}
        {result && !isImportable(row) && <Button size="sm" variant="ghost"
          disabled={checking || props.importing} onClick={() => void again()}>重新检查</Button>}
        {result?.acct_available && <span className="quiet">{result.acct_version}</span>}
      </div>
    </td>
  </tr>;
}

export function DiscoveryResults(props: DiscoveryResultsProps) {
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");
  const needle = useDeferredValue(query).trim().toLowerCase();
  const [unsupported, setUnsupported] = useState(false);
  const supported = props.rows.filter(hasSupportedHarness);
  const hidden = props.rows.length - supported.length;
  const candidates = unsupported ? props.rows : supported;
  const usable = candidates.filter(isImportable).length;
  const config = candidates.filter(row => row.result !== null).length - usable;
  const visible = candidates.filter(row => {
    if ((filter === "usable" && !isImportable(row)) || (filter === "config" && (!row.result || isImportable(row)))) return false;
    return [row.candidate.name, endpointLabel(row.candidate.target), row.candidate.id].join(" ").toLowerCase().includes(needle);
  });
  return <>
    <div className="page-actions">
      <SegmentedRadio label="候选设备筛选" value={filter} options={[
        { value: "all", label: "全部 (" + candidates.length + ")" },
        { value: "usable", label: "检查通过 (" + usable + ")" },
        { value: "config", label: "需要配置 (" + config + ")" },
      ]} onChange={setFilter} />
      <input className="field-input" type="search" aria-label="搜索候选设备" style={{ width: 230 }} value={query}
        placeholder="搜索设备名或连接地址" onChange={event => setQuery(event.target.value)} />
    </div>
    {hidden > 0 && <label className="quiet"><input type="checkbox" checked={unsupported}
      onChange={event => setUnsupported(event.target.checked)} />显示未安装 Codex 或 AGY 的设备 ({hidden})</label>}
    {!visible.length ? <p className="quiet">没有匹配的设备。</p> :
      <table className="data-table discovery-table">
        <caption className="sr-only">扫描到的候选设备</caption>
        <colgroup><col style={{ width: 36 }} /><col style={{ width: "29%" }} /><col style={{ width: 100 }} /><col /></colgroup>
        <thead><tr>
          <th scope="col"><span className="sr-only">选择</span></th><th scope="col">设备与地址</th>
          <th scope="col">系统</th><th scope="col">检查结果</th>
        </tr></thead>
        <tbody>{visible.map(row => <CandidateRow key={row.candidate.id} row={row} props={props} />)}</tbody>
      </table>}
    <div className="page-actions">
      <p className="quiet">添加时会复查所选设备的连接与组件。</p>
      <Button variant="primary" onClick={props.onImport} disabled={props.importing || !props.importCount}>
        添加所选设备 ({props.importCount})</Button>
    </div>
  </>;
}
