import { useMemo, useState } from "react";
import { RefreshCw, Search, X, ScanLine } from "lucide-react";
import { snapshotStore, useSnapshotStore } from "../state/snapshotStore";
import { isPending, needsUpdate, readFor } from "../state/quotaRequests";
import { accountEntries } from "../lib/view";
import { Button, InlineNotice, SegmentedTabs, SkeletonGroup } from "../ui";
import { WorkbenchView, type AccountActions } from "../workbench/WorkbenchView";
import { matchesSearch, requestsFor, type Filter } from "../workbench/accountRows";
import { MagpieLedger } from "./MagpieLedger";

const filters = [
  { value: "all", label: "全部账号" }, { value: "codex", label: "Codex" },
  { value: "agy", label: "AGY" }, { value: "magpie", label: "Magpie" },
] as const;

export interface OverviewViewProps extends AccountActions {
  nodeId: string | null;
  onOpenSettings: () => void;
}

function BatchStatus() {
  const store = useSnapshotStore();
  const batch = store.quotaBatch;
  if (!batch) return null;
  const rows = batch.requests.map(request => readFor(store, request));
  const pending = rows.filter(isPending).length;
  const ok = rows.filter(r => r?.state === "ok").length;
  const failed = rows.filter(r => r?.state === "failed").length;
  const cached = rows.filter(r => r?.state === "cached").length;
  const stale = rows.length - pending - ok - failed - cached;
  const retry = batch.requests.filter(r => !needsUpdate(store, r.node) && ["failed", "cached"].includes(readFor(store, r)?.state ?? ""));
  return <div className={"batch-result" + (failed ? " has-errors" : "")} role="status">
    <span>{batch.title} · {pending ? "已查询 " + (rows.length - pending) + " / " + rows.length
      : "已刷新 " + ok + " 项"}{failed ? "，" + failed + " 项失败" : ""}{cached ? "，" + cached + " 项仅有缓存" : ""}
      {stale ? "，" + stale + " 项因账号变更已跳过" : ""}</span>
    {!pending && retry.length > 0 && <Button variant="ghost" size="sm"
      onClick={() => void snapshotStore.quota.batch(retry, "重试额度")}>重试未更新项</Button>}
    <Button variant="ghost" size="sm" aria-label="收起额度查询结果" icon={<X size={14} />}
      onClick={snapshotStore.quota.clear} />
  </div>;
}

export function OverviewView(props: OverviewViewProps) {
  const { nodeId, onOpenSettings } = props;
  const state = useSnapshotStore();
  const single = nodeId !== null;
  const nodes = useMemo(() => state.nodes.filter(n => single ? n.id === nodeId : n.enabled), [state.nodes, single, nodeId]);
  const [filter, setFilter] = useState<Filter>("all");
  const [search, setSearch] = useState("");
  const text = search.trim().toLowerCase();
  const requests = nodes.flatMap(node => filter !== "magpie" && needsUpdate(state, node) ? []
    : requestsFor(node, state.snapshots[node.id], filter, text));
  const title = single ? nodes[0]?.name ?? "设备账号" : "账号总览";
  const hasMatch = !text || nodes.some(node => accountEntries(state.snapshots[node.id]?.accounts.data)
    .some(a => (filter === "all" || filter === a.provider) && matchesSearch(a, text)));
  const reading = single ? !!state.readingNodes?.[nodeId] : state.refreshing;
  const querying = requests.length > 0 && requests.some(r => isPending(readFor(state, r)));
  const clear = () => { setSearch(""); setFilter("all"); };
  const quotaName = filter === "magpie" ? "刷新网关额度" : text ? "刷新筛选结果" : "刷新额度";
  const listLabel = (single ? title : "全部设备") + " · " + filters.find(f => f.value === filter)!.label;

  return <div className="main-inner account-view">
    <div className="accounts-header">
      <div className="page-actions">
        <h1 title={title} className="truncate">{title}</h1>
        <div className="toolbar-buttons">
          <Button data-action="refresh-state" icon={<ScanLine size={16} />} variant="secondary" className="has-tip"
            disabled={reading} onClick={() => void (single ? snapshotStore.refreshNodeState(nodeId) : snapshotStore.refreshAllState())}
            description={(single ? "检查这台设备" : "检查全部已启用设备") + "的连接、当前登录和账号列表。额度需单独刷新。"}>{single ? "刷新状态" : "刷新设备"}</Button>
          <Button className="has-tip" icon={<RefreshCw size={15} className={querying ? "spin" : ""} />} variant="primary"
            {...(requests.length ? {} : { disabledReason: "当前没有可查询额度的账号或网关" })}
            disabled={querying} description={listLabel + "，仅查询当前列表中的可用项目"}
            onClick={() => void snapshotStore.quota.batch(requests, listLabel)}>{querying ? "查询中…" : quotaName}</Button>
        </div>
      </div>
      <div className="account-filters">
        <SegmentedTabs value={filter} options={filters} onChange={next => { setFilter(next); setSearch(""); }}
          label="账号类型" panelId="overview-panel" enableNumberShortcuts />
        {filter !== "magpie" && <label className="search-box"><Search size={15} />
          <input type="search" name="account-search" autoComplete="off" placeholder="搜索账号、邮箱或项目…" aria-label="搜索账号" value={search}
            onChange={event => setSearch(event.target.value)} /></label>}
      </div>
      <BatchStatus />
    </div>
    <div role="tabpanel" aria-labelledby={"overview-panel-" + filter} id="overview-panel" tabIndex={0}>
      {!nodes.length ? (state.loading ? <SkeletonGroup lines={3} /> :
        <InlineNotice tone="sunken" action={<Button onClick={onOpenSettings}>管理设备</Button>}>
          {single ? "设备已移除。" : "请先添加或启用一台设备。"}
        </InlineNotice>)
      : filter === "magpie" ? <>
        {!nodes.some(n => state.snapshots[n.id]?.quota.data?.magpie) &&
          <p className="quiet">用「刷新网关额度」查看已配置网关的可用额度。</p>}
        <MagpieLedger nodes={nodes} snapshots={state.snapshots} onOpenDevice={props.onOpenDevice} />
      </> : !hasMatch ? <InlineNotice tone="sunken" action={<Button onClick={clear}>清除筛选</Button>}>
        没有匹配的账号。</InlineNotice> : nodes.map(node => <WorkbenchView key={node.id}
        {...props} node={node} snapshot={state.snapshots[node.id]} cache={state.lastOnlineSnapshots[node.id]}
        onLoginAdded={clear} {...{ single, text, filter }} />)}
    </div>
  </div>;
}
