import { useState } from "react";
import { Check, CircleAlert, RefreshCw, LoaderCircle } from "lucide-react";
import { Button, QuotaBar, reasonProps, type MenuEntry } from "../ui";
import { ResetCredits } from "../ui/ResetCredits";
import { SaveCurrentLoginDialog } from "../dialogs/SaveCurrentLoginDialog";
import type { AccountEntry, AgyQuotaEntry, CodexQuotaEntry, DesktopPreferences, ManagedNode, NodeSnapshot, QuotaWindow } from "../lib/types";
import type { SwitchTarget } from "../lib/view";
import { formatClockTime, formatLocalTime, formatPercent, isStaleTimestamp } from "../lib/format";
import { windowPct } from "../lib/quotaView";
import { quotaAction } from "../lib/quotaProblems";
import { snapshotStore, useSnapshotStore } from "../state/snapshotStore";
import { quotaQuery, readFor, isPending } from "../state/quotaRequests";
import { AccountRowMenu } from "./AccountRowMenu";
import { useChromeMenu } from "./useChromeMenu";
import { useTransientNote } from "./SourceTag";
import { aliasLabel, isProject, switchTarget, type Group } from "./accountRows";

type RowProps = {
  node: ManagedNode;
  snapshot: NodeSnapshot;
  group: Group;
  account: AccountEntry;
  current: boolean;
  offline: boolean;
  upgrade: boolean;
  disabledReason: string | null;
  onOpenSwitch: (target: SwitchTarget) => void;
  preferences: DesktopPreferences;
  onUpdatePreferences: (prefs: DesktopPreferences) => Promise<void>;
};

function Meter({ value, name, alias, offline }: {
  value: QuotaWindow | null; name: string; alias: string; offline: boolean;
}) {
  const pct = windowPct(value);
  const reset = value?.reset_at;
  const time = reset && Number.isFinite(Date.parse(reset))
    ? (new Date(reset).toDateString() === new Date().toDateString() ? formatClockTime(reset) : formatLocalTime(reset)) : null;
  return <div className="window-reading" title={time ? name + " · " + time + " 重置" : name}>
    <div className="window-line"><span>{name}</span><strong className={pct !== null && pct <= 15 ? "low" : ""}>
      {pct === null ? "未知" : formatPercent(pct)}
    </strong></div>
    {pct !== null && <QuotaBar label={alias + " · " + name} pct={pct} offline={offline} />}
    {time && <span className="reset-time">{time} 重置</span>}
  </div>;
}

export function Windows({ entry, alias, offline = false }: {
  entry: CodexQuotaEntry | AgyQuotaEntry; alias: string; offline?: boolean;
}) {
  const windows = "windows" in entry ? [
    ["5 小时", entry.windows["5h"]], ["7 天", entry.windows["7d"]],
  ] as const : [
    ["Gemini 5 小时", entry.buckets.gemini_5h], ["Gemini 周", entry.buckets.gemini_weekly],
    ["第三方 5 小时", entry.buckets.third_party_5h], ["第三方 周", entry.buckets.third_party_weekly],
  ] as const;
  return <div className={"window-stack" + ("buckets" in entry ? " agy-windows" : "")}>
    {windows.map(([name, value]) => <Meter key={name} {...{ value, name, alias, offline }} />)}
    {"windows" in entry && entry.ordinary_usage_allowed === false && <span className="quota-issue">常规用量已受限</span>}
  </div>;
}

function AccountActions({ account, node, current, disabledReason, extraItems, setNote }: Pick<RowProps,
  "account" | "node" | "current" | "disabledReason"> & { extraItems: MenuEntry[]; setNote: ReturnType<typeof useTransientNote>[1] }) {
  const [saving, setSaving] = useState(false);
  const unsaved = account.provider === "agy" && account.alias === "active";
  const canSave = current && account.scope !== "headless";
  const save = { key: "save", label: "保存当前登录", onSelect: () => setSaving(true), ...reasonProps(disabledReason) };
  return <>
    {unsaved ? <Button variant="ghost" className="save-login" size="sm" onClick={save.onSelect} aria-label="保存当前登录" {...reasonProps(disabledReason)}>保存</Button>
      : <AccountRowMenu node={node} provider={account.provider} scope={account.scope} alias={account.alias}
        disabledReason={disabledReason} onRefreshNode={snapshotStore.refreshNodeState} onNote={setNote}
        extraItems={canSave ? [save, ...extraItems] : extraItems} />}
    {saving && <SaveCurrentLoginDialog node={node} provider={account.provider} disabledReason={disabledReason}
      onClose={() => setSaving(false)} onSaved={snapshotStore.refreshNodeState} />}
  </>;
}

function AgyActions(props: RowProps & { setNote: ReturnType<typeof useTransientNote>[1] }) {
  const { extraItems } = useChromeMenu(props.account, props.preferences, props.onUpdatePreferences, props.setNote);
  return <AccountActions {...props} extraItems={extraItems} />;
}

export function AccountLine(props: RowProps) {
  const { account, node, group, snapshot, current, disabledReason, onOpenSwitch, offline, upgrade } = props;
  const [note, setNote] = useTransientNote();
  const provider = group.provider;
  const alias = aliasLabel(provider, account.alias);
  const data = snapshot.quota.data;
  const codex = provider === "codex" ? data?.codex.find(q => q.alias === account.alias && q.scope === (account.scope ?? "desktop")) : null;
  const agy = provider === "agy" ? data?.agy.find(q => q.alias === account.alias) : null;
  const entry = codex ?? agy;
  const project = isProject(snapshot, account);
  const projectInfo = [account.project_id ?? agy?.project_id, account.location ?? agy?.location].filter(Boolean).join(" · ");
  const request = { node, query: quotaQuery(account) };
  const read = readFor(useSnapshotStore(), request);
  const busy = isPending(read);
  const failed = read?.state === "failed" || !!entry?.error;
  const source = offline || failed || codex?.source === "rollout_cache" ? "上次" : "更新";
  const observed = entry?.snapshot_at;
  const target = switchTarget(node, snapshot, account);
  const action = group.scope === "headless-default" ? "设为默认" : "切换";
  const windowError = read?.state === "failed" ? read.message : entry?.error ? quotaAction(entry.error) : null;
  const plan = codex?.plan ?? (!project ? account.user_tier ?? agy?.user_tier : null);
  const btnText = busy && read ? read.message : failed ? "重试" : entry ? "刷新" : "查额度";

  return <li className={"account-line" + (current ? " is-current" : "")}
    data-alias={account.alias} data-scope={account.scope ?? "agy"} aria-label={node.name + " · " + group.title + " · " + alias}>
    <div className="account-name">
      <div className="account-title"><strong title={alias}>{alias}</strong>
        {plan && <span className="plan" title={plan}>{plan}</span>}
      </div>
      {account.email && <span className="email truncate" title={account.email}>{account.email}</span>}
      {account.scope === "headless" && account.codex_home && <span className="slot-path truncate" title={account.codex_home}>
        {account.codex_home}
      </span>}
      <ResetCredits entry={codex ?? null} />
    </div>
    <div className="reading-area">
      {project ? <div className="project-billing"><strong>GCP 按项目计费，订阅额度不适用</strong>
        {projectInfo && <span title={projectInfo}>{projectInfo}</span>}</div>
        : entry && !entry.error ? <Windows {...{ entry, alias, offline }} /> : (upgrade || !windowError) && (
          <span className="quiet">{upgrade ? "" : busy ? "正在获取剩余额度…" : offline ? "没有缓存" : "尚未查询"}</span>)}
      {!project && !upgrade && windowError && <span role="status" className="row-error"><CircleAlert size={14} />{windowError}</span>}
    </div>
    <div className="read-controls">
      {!project && !upgrade && <>
        <Button size="sm" variant="ghost" className="read-one" aria-label={node.name + " · " + group.title + " · " + alias + " · " + (failed ? "重试额度" : "刷新额度")}
          onClick={() => void snapshotStore.quota.refresh(request)}
          icon={busy ? <LoaderCircle className="spin" size={14} /> : <RefreshCw size={14} />}
          {...reasonProps(disabledReason ?? (busy ? "正在查询该账号" : null))}>{btnText}</Button>
        {observed && !entry?.error && <span className="read-time" title={formatLocalTime(observed) + (source === "上次" ? " 的历史读数" : " 更新")}>
          {source} {isStaleTimestamp(observed) ? formatLocalTime(observed) : formatClockTime(observed)}</span>}
        {read?.state === "cached" && <span className="quota-issue">仅缓存</span>}
      </>}
      {upgrade && entry && !project && <span className="read-time">上次读数</span>}
    </div>
    <div className="target-action">
      {current ? <span className="using-state"><Check size={15} strokeWidth={2.4} />{group.current}</span>
        : target && <Button size="sm" className="switch-account" aria-label={group.title + " · " + action + " " + alias}
          onClick={() => onOpenSwitch(target)} {...reasonProps(disabledReason)}>{action}</Button>}
    </div>
    <div className="line-tools">
      {provider === "agy" ? <AgyActions {...props} setNote={setNote} /> :
        <AccountActions {...props} extraItems={[]} setNote={setNote} />}
    </div>
    {note && <span className={"line-note " + (note.tone === "warn" ? "quota-issue" : "")} role="status">{note.text}</span>}
  </li>;
}
