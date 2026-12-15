import { useState } from "react";
import { ChevronRight, Monitor, Plus, Server, TerminalSquare, Timer, CircleHelp } from "lucide-react";
import type { AccountProvider, DesktopPreferences, ManagedNode, NodeSnapshot } from "../lib/types";
import { accountEntries, deviceVisualStatus, needsRecovery, type SwitchTarget } from "../lib/view";
import { needsUpdate } from "../state/quotaRequests";
import { deviceActionReason } from "../lib/connectivity";
import { formatClockTime, formatNodeEndpoint } from "../lib/format";
import { openNodeTerminal } from "../lib/api";
import { snapshotStore, useSnapshotStore } from "../state/snapshotStore";
import type { LastOnlineSnapshot } from "../state/snapshotMerge";
import { useNodeLock } from "../state/useNodeLock";
import { Button, InlineNotice, Menu, reasonProps, SkeletonLine, StatusDot } from "../ui";
import { CacheNotice } from "./CacheNotice";
import { LoginPendingBanner } from "./LoginPendingBanner";
import { RecoveryBanner } from "./RecoveryBanner";
import { AccountLine } from "./AccountLine";
import { groupAccounts, groups, matchesSearch, aliasLabel, type Filter } from "./accountRows";
import { ConnectionActions } from "../settings/ConnectionActions";

export type { SwitchTarget };
export interface AccountActions {
  preferences: DesktopPreferences;
  onUpdatePreferences: (prefs: DesktopPreferences) => Promise<void>;
  onOpenSwitch: (target: SwitchTarget) => void;
  onOpenAddAccount: (node: ManagedNode, provider: AccountProvider, scope?: "desktop" | "headless") => void;
  onOpenWarmup: (nodeId: string) => void;
  onEditNode: (node: ManagedNode) => void;
  onOpenOpsBar: () => void;
  onOpenDevice: (nodeId: string) => void;
}

export interface WorkbenchViewProps extends AccountActions {
  node: ManagedNode;
  snapshot: NodeSnapshot | undefined;
  cache: LastOnlineSnapshot | undefined;
  filter: Filter;
  text: string;
  single: boolean;
  onLoginAdded: () => void;
}

export function WorkbenchView(props: WorkbenchViewProps) {
  const { node, snapshot, cache, single, filter, text, onEditNode, onOpenDevice, onOpenOpsBar, onOpenAddAccount, onOpenWarmup } = props;
  const live = useSnapshotStore();
  const lock = useNodeLock(node.id);
  const [failure, setFailure] = useState("");
  const reading = !!live.readingNodes?.[node.id];
  const online = snapshot?.connectivity.state === "ready" && !snapshot.refreshError;
  const cached = !online && props.preferences.offline_codex_fallback && snapshot?.connectivity.state === "unreachable" ? cache : null;
  const shown = online || snapshot?.refreshError ? snapshot : cached?.snapshot;
  const status = deviceVisualStatus(snapshot);
  const reason = deviceActionReason(snapshot) ?? lock.busyReason;
  const entries = accountEntries(shown?.accounts.data);
  const upgrade = needsUpdate(live, node);
  const hasSlots = entries.some(a => a.provider === "codex" && a.scope === "headless");
  const type = node.target.kind;
  const Icon = type === "local" ? Monitor : type === "ssh" ? Server : TerminalSquare;
  const refresh = () => void snapshotStore.refreshNodeState(node.id);
  const openTerminal = async () => {
    setFailure("");
    try { await openNodeTerminal({ node_id: node.id, provider: null, scope: null, alias: null }); }
    catch { setFailure("无法打开终端，请检查设备的连接设置。"); }
  };

  if (!node.enabled && !single) return null;
  if (text && !entries.some(a => (filter === "all" || filter === a.provider) && matchesSearch(a, text))) return null;

  return <section className="device-section" data-device={node.id} aria-label={node.name}>
    <div className="device-heading">
      <div className="device-name">
        <Icon size={18} aria-hidden="true" />
        {single ? <h2 className="truncate" title={formatNodeEndpoint(node.target)}>{formatNodeEndpoint(node.target)}</h2>
          : <button type="button" className="device-link" title={node.name} onClick={() => onOpenDevice(node.id)}>
            <span className="truncate">{node.name}</span><ChevronRight size={15} /></button>}
        {node.enabled && online && <span className="online"><StatusDot status={status.status} label={status.label} />{status.label}</span>}
        {node.enabled && <span className="quiet device-time">{reading ? "读取中…" : online ? formatClockTime(live.updatedAt[node.id]) : ""}</span>}
      </div>
      <div className="device-tools">
        {online && node.enabled && <>
          {hasSlots && filter !== "agy" && <Button size="sm" variant="ghost" onClick={() => onOpenWarmup(node.id)}
            icon={<Timer size={15} />} {...reasonProps(reason)} description="为指定隔离槽发送轻量请求，可设置定时预热">预热</Button>}
          <Button size="sm" variant="ghost" className="add-account" icon={<Plus size={15} />}
            onClick={() => onOpenAddAccount(node, filter === "agy" ? "agy" : "codex")}
            {...reasonProps(reason)}>添加账号</Button>
        </>}
        <Menu label={"更多设备操作：" + node.name} items={[
          { key: "edit", label: "编辑设备", onSelect: () => onEditNode(node) },
          { key: "refresh", label: "刷新设备状态", description: "检查连接、当前登录和账号列表。额度需单独刷新。", onSelect: refresh, ...reasonProps(reading ? "正在读取设备" : null) },
          { key: "terminal", label: "打开终端", onSelect: () => void openTerminal(), ...reasonProps(reason) },
        ]} />
      </div>
    </div>
    {failure && <InlineNotice tone="warn">{failure}</InlineNotice>}
    {!node.enabled ? <InlineNotice tone="sunken" action={<Button size="sm" onClick={() => onEditNode(node)}>编辑设备</Button>}>已停用这台设备。</InlineNotice>
      : !snapshot && !live.nodeErrors[node.id] && live.refreshing ? <SkeletonLine />
      : !online || upgrade ? <ConnectionActions upgrade={upgrade} node={node} snapshot={snapshot} onEdit={() => onEditNode(node)} onRetry={refresh} busy={reading} />
      : null}
    {node.enabled && online && snapshot && needsRecovery(snapshot) &&
      <RecoveryBanner node={node} snapshot={snapshot} onRefreshNode={snapshotStore.refreshNodeState} onOpenOpsBar={onOpenOpsBar} />}
    {node.enabled && online && snapshot && (!snapshot.status.ok || !snapshot.accounts.ok) &&
      <InlineNotice tone="warn" action={<Button size="sm" onClick={refresh} disabled={reading}>重试</Button>}>
        {!snapshot.accounts.ok ? "账号列表读取失败。" : "无法确认当前登录。"}
      </InlineNotice>}
    {node.enabled && cached && <CacheNotice recordedAt={cached.at} />}
    <LoginPendingBanner nodeId={node.id} onRefreshNode={snapshotStore.refreshNodeState} onHighlight={props.onLoginAdded} />
    {node.enabled && shown && <div className="account-table">
      <div className="account-head" aria-hidden="true">
        <span>账号</span><span>剩余额度</span><span>{upgrade ? "" : "查询"}</span><span>登录状态</span>
      </div>
      {groups.filter(g => filter === "all" || filter === g.provider).map(group => {
        const { current, entries: all } = groupAccounts(shown, group);
        const rows = all.filter(a => matchesSearch(a, text));
        if (!rows.length && (text || !online || !shown.accounts.ok)) return null;
        const isolated = group.scope === "headless-default";
        return <div key={group.title} className="account-group">
          <div className="scope-header">
            {group.provider === "codex" ? <details className="scope-guide">
              <summary>
                <strong>{group.title}</strong>
                <span>{isolated ? "每个任务可单独指定账号" : "桌面和普通命令行"}</span>
                <CircleHelp size={14} aria-hidden="true" />
              </summary>
              {isolated ? <p>
                每个槽有独立的 CODEX_HOME，登录凭据放在 <code>~/.codex-accounts/槽名</code>。
                用 <code>acct run codex 槽名</code> 指定账号，用 <code>default</code> 选默认槽。
                更改默认槽只影响新任务。可以从行尾菜单重命名或移除槽。
              </p> : <p>
                桌面和未指定 CODEX_HOME 的命令行共用 <code>~/.codex</code>。
                切换会替换这份登录。需要多个账号同时工作时，可为任务添加隔离槽。
              </p>}
            </details> : <strong>AGY</strong>}
            {isolated && online && rows.length > 0 && <Button size="sm" variant="ghost" icon={<Plus size={14} />}
              {...reasonProps(reason)} onClick={() => onOpenAddAccount(node, "codex", "headless")}>添加隔离槽</Button>}
          </div>
          {current && !all.some(a => a.alias === current) && !text &&
            <p className="unlisted">{group.title} 当前登录为 {aliasLabel(group.provider, current)}，尚未保存。</p>}
          {rows.length ? <ul aria-label={group.title}>{rows.map(account =>
            <AccountLine key={JSON.stringify([live.configRevision[node.id], account.alias])}
              {...props} snapshot={shown} account={account} group={group}
              current={current === account.alias} offline={!online} upgrade={upgrade} disabledReason={reason} />)}</ul>
            : <div className="empty-scope"><span className="quiet">{isolated ? "还没有隔离槽" : "还没有账号"}</span>
              <Button size="sm" variant="ghost" {...reasonProps(reason)}
                onClick={() => onOpenAddAccount(node, group.provider, group.scope === "headless-default" ? "headless" : "desktop")}>
                添加{group.scope === "headless-default" ? "隔离槽" : "账号"}
              </Button></div>}
        </div>;
      })}
    </div>}
  </section>;
}
