import { useEffect, useState } from "react";
import { WarmupScheduleSection } from "../dialogs/WarmupScheduleSection";
import { ipcCall } from "../lib/ipc";
import type { DesktopPreferences, ManagedNode, NodeCallOutcome } from "../lib/types";
import type { DesktopUpdates } from "../state/desktopUpdates";
import { snapshotStore, useSnapshotStore } from "../state/snapshotStore";
import { useNodeLock } from "../state/useNodeLock";
import { Button } from "../ui";
import type { PreferencesPanelProps } from "./PreferencesPanel";

type Props = Omit<PreferencesPanelProps, "loading"> & { updates: DesktopUpdates };

function autoForm(p: DesktopPreferences) {
  return {
    auto_quota: !!p.auto_quota, auto_save_logins: !!p.auto_save_logins,
    close_to_tray: !!p.close_to_tray, check_updates: p.check_updates ?? true,
    quota_interval_mins: String(p.quota_interval_mins ?? 30),
  };
}

function DesktopAutomation({ preferences, onUpdatePreferences, updates }: Props) {
  const [draft, setDraft] = useState(() => autoForm(preferences));
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState("");
  const interval = Number(draft.quota_interval_mins);
  const invalid = !Number.isInteger(interval) || interval < 5 || interval > 1440;
  function patch(value: Partial<typeof draft>) {
    setDraft(previous => ({ ...previous, ...value }));
    setMessage("");
  }
  async function save() {
    setSaving(true);
    try {
      const next = await onUpdatePreferences({ ...preferences, ...draft,
        quota_interval_mins: draft.auto_quota ? interval : preferences.quota_interval_mins ?? 30 });
      setDraft(autoForm(next));
      setMessage("桌面自动化设置已保存。");
    } catch {
      setMessage("没有保存，请重新读取桌面偏好后再试。");
    } finally { setSaving(false); }
  }
  return <section className="settings-section">
    <h2>自动化与后台运行</h2>
    <fieldset disabled={saving} className="form-stack">
      <div className="setting-row">
        <div>
          <label><input name="auto_quota" type="checkbox" checked={draft.auto_quota}
            onChange={e => patch({ auto_quota: e.target.checked })} /> 自动查额度</label>
          <p className="field-hint">启动时查询在线设备的 Codex 和 AGY 账号。切回前台时只补查已到期的账号。</p>
        </div>
        <label className="inline-actions">每
          <input name="quota_interval_mins" type="number" min="5" max="1440" aria-label="查额度间隔（分钟）"
            className="field-input short-number" disabled={!draft.auto_quota} value={draft.quota_interval_mins}
            onChange={e => patch({ quota_interval_mins: e.target.value })} aria-invalid={draft.auto_quota && invalid} />
          分钟</label>
      </div>
      {draft.auto_quota && invalid && <p role="alert" className="field-error">请输入 5 到 1440 之间的整数。</p>}
      <div>
        <label><input name="auto_save_logins" type="checkbox" checked={draft.auto_save_logins}
          onChange={e => patch({ auto_save_logins: e.target.checked })} /> 自动保存本机新登录</label>
        <p className="field-hint">启动或回到前台时，把新登录的 Codex 共用账号和 AGY 账号保存到本机列表。已有账号、远端设备和隔离槽保持原样。</p>
      </div>
      <div>
        <label><input name="close_to_tray" type="checkbox" checked={draft.close_to_tray} disabled={!updates.info?.tray && !draft.close_to_tray}
          onChange={e => patch({ close_to_tray: e.target.checked })} /> 关闭窗口后留在托盘</label>
        <p className="field-hint">{updates.info?.tray ? "单击托盘图标恢复窗口，右键菜单可退出应用。" : "当前环境无法使用系统托盘，关闭窗口会退出应用。"}</p>
      </div>
      <div>
        <label><input name="check_updates" type="checkbox" checked={draft.check_updates}
          onChange={e => patch({ check_updates: e.target.checked })} /> 启动时检查桌面更新</label>
        <p className="field-hint">{updates.info?.updater ? "有新版本时提醒，确认后才会下载安装。" : "使用已配置签名更新的版本后生效。"}</p>
      </div>
      <div className="inline-actions">
        <Button variant="primary" disabled={draft.auto_quota && invalid} onClick={() => void save()}>
          {saving ? "正在保存…" : "保存桌面自动化设置"}
        </Button>
        <span role="status">{message}</span>
      </div>
    </fieldset>
  </section>;
}

type RetrySettings = { enabled: boolean; timeout_secs: number };
const retrySettings = (node: ManagedNode, settings: RetrySettings | null) =>
  ipcCall<NodeCallOutcome<RetrySettings>>("agy_retry_settings", { expected_node: node, settings });

function RetrySection({ node }: { node: ManagedNode }) {
  const lock = useNodeLock(node.id);
  const [retry, setRetry] = useState<RetrySettings>();
  const [timeout, setTimeoutText] = useState("180");
  const [message, setMessage] = useState("");
  const [attempt, setAttempt] = useState(0);
  const seconds = Number(timeout);
  const invalid = !Number.isInteger(seconds) || seconds < 1 || seconds > 86400;
  useEffect(() => {
    let live = true;
    setMessage("");
    retrySettings(node, null).then(r => {
      if (!live) return;
      if (!r.ok || !r.data) throw Error();
      setRetry(r.data);
      setTimeoutText(String(r.data.timeout_secs));
    }).catch(() => { if (live) setMessage("无法读取 AGY 设置，请检查设备连接和 acct 版本。"); });
    return () => { live = false; };
  }, [node, attempt]);
  async function save() {
    if (!retry || retry.enabled && invalid) return;
    try {
      const r = await lock.runWithLock("保存 AGY 设置", () => retrySettings(node, { ...retry, timeout_secs: invalid ? retry.timeout_secs : seconds }));
      if (!r.ok || !r.data) throw Error();
      setRetry(r.data);
      setTimeoutText(String(r.data.timeout_secs));
      setMessage(r.data.enabled ? "已设置异常重试上限。" : "已关闭异常重试上限。");
      snapshotStore.bumpOperationsVersion();
    } catch { setMessage("未能保存 AGY 设置，请检查设备连接和 acct 版本。"); }
  }
  return <div className="form-stack">
    <h3>AGY 异常重试</h3>
    <p className="field-hint">直接运行的受管任务超时后会停止，请核对额度后手动接续。通过 AGY_BIN 指定了消费备用槽时，可尝试交接原会话一次。默认登录保持不变。</p>
    <details><summary>哪些设置会生效</summary>
      <p className="field-hint">只限制持续出错的重试时间，正常任务没有这个上限。命令行或桥接脚本显式指定的秒数优先。收到明确的 429 限流响应时，已配置的桥接脚本也可尝试一次交接。</p>
    </details>
    {!retry ? message ? <div className="inline-actions">
      <span role="status">{message}</span><Button onClick={() => setAttempt(n => n + 1)}>重新读取</Button>
    </div> : <span role="status">正在读取 AGY 设置…</span> : <>
      <fieldset className="inline-actions" disabled={!!lock.busyReason}>
        <label><input name="agy_retry_enabled" type="checkbox" checked={retry.enabled}
          onChange={e => { setRetry({ ...retry, enabled: e.target.checked }); setMessage(""); }} /> 限制持续重试时间</label>
        <label className="inline-actions"><input name="agy_retry_seconds" aria-label="AGY 重试上限（秒）" type="number" min="1" max="86400"
          disabled={!retry.enabled} className="field-input short-number" value={timeout} aria-invalid={retry.enabled && invalid}
          onChange={e => { setTimeoutText(e.target.value); setMessage(""); }} /> 秒</label>
        <Button disabled={retry.enabled && invalid} onClick={() => void save()}>保存 AGY 设置</Button>
        <span role="status">{message}</span>
      </fieldset>
      {retry.enabled && invalid && <p className="field-error" role="alert">请输入 1 到 86400 之间的整数。</p>}
    </>}
  </div>;
}

function DeviceAutomation({ node, slots }: { node: ManagedNode; slots: string[] }) {
  const [selection, setSelection] = useState<string[]>([]);
  return <>
    <RetrySection node={node} />
    <div className="form-stack">
      <h3>Codex 隔离槽预热</h3>
      <p className="field-hint">由设备按计划发起请求，可能消耗额度。退出桌面端后计划仍会运行。</p>
      {slots.length ? <div className="inline-actions" role="group" aria-label="选择预热账号">
        {slots.map(alias => <label key={alias}><input type="checkbox" checked={selection.includes(alias)}
          onChange={e => setSelection(e.target.checked ? [...selection, alias] : selection.filter(a => a !== alias))} /> {alias}</label>)}
      </div> : <p className="field-hint">添加隔离槽后即可开启预热。</p>}
      <WarmupScheduleSection node={node} slots={slots} selected={selection.filter(a => slots.includes(a))} disabled={false} manage />
    </div>
  </>;
}

export function AutomationPanel(props: Props) {
  const { nodes, snapshots, configRevision } = useSnapshotStore();
  const [id, setId] = useState("");
  const node = nodes.find(n => n.id === id) ?? nodes.find(n => n.target.kind === "local") ?? nodes[0];
  const snapshot = node && snapshots[node.id];
  const slots = snapshot?.status.data?.providers.codex.headless_slots.map(s => s.alias) ?? [];
  return <>
    <DesktopAutomation {...props} />
    <section className="settings-section">
      <div className="setting-row">
        <h2>设备上的任务</h2>
        <select className="field-select" aria-label="配置任务的设备" value={node?.id ?? ""} onChange={e => setId(e.target.value)}>
          {nodes.map(n => <option key={n.id} value={n.id}>{n.name}</option>)}
        </select>
      </div>
      {node?.enabled && snapshot?.connectivity.state === "ready" && !snapshot.refreshError
        ? <DeviceAutomation node={node} slots={slots} key={node.id + ":" + configRevision[node.id]} />
        : <p className="field-hint">选择在线设备后可管理 AGY 异常重试和 Codex 定时预热。</p>}
    </section>
  </>;
}
