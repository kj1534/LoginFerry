// 定时自动预热：把「每 N 分钟跑一次 acct warmup codex」交给设备自己的系统调度器。
//
// 状态只在设备或槽位数变化时读一次；读写票据与写入锁的细节在 `useWarmupSchedule`。

import { useId, useState } from "react";

import { scheduleWarmupDisable, scheduleWarmupEnable } from "../lib/api";
import { formatLocalTime } from "../lib/format";
import type { ManagedNode, ScheduleWarmupEnableRequest } from "../lib/types";
import { Button, reasonProps } from "../ui";
import { BACKEND_LABEL, PRESETS, scheduleText, targetText } from "./scheduleText";
import { useWarmupSchedule } from "./useWarmupSchedule";

export interface WarmupScheduleSectionProps {
  node: ManagedNode;
  /** 这台设备上的 Codex 隔离运行槽。 */
  slots: readonly string[];
  /** 预热弹窗里当前勾选的账号。 */
  selected: readonly string[];
  /** 设备忙或正在预热时禁用所有写入。 */
  disabled: boolean;
  /** 设置页可在移除所有槽位后停用遗留计划。 */
  manage?: boolean;
}
const ROW = { display: "flex", alignItems: "center", gap: "var(--sp-2)", flexWrap: "wrap" } as const;
const HINT = { fontSize: "var(--fs-meta)", lineHeight: "var(--lh-meta)", color: "var(--ink-tertiary)" } as const;
const BOX = {
  display: "flex", flexDirection: "column", gap: "var(--sp-2)", padding: "var(--sp-3)",
  borderRadius: "var(--r-md)", background: "var(--surface-sunken)",
} as const;

export function WarmupScheduleSection({ node, slots, selected, disabled, manage }: WarmupScheduleSectionProps) {
  const [draftPreset, setPreset] = useState<string>();
  const [draftInterval, setIntervalText] = useState<string>();
  const [draftJitter, setJitter] = useState<string>();
  const [draftCron, setCron] = useState<string>();
  const [target, setTarget] = useState<"all" | "selected" | "keep">();
  const presetId = useId();
  const nodeId = node.id;
  const slotCount = slots.length;
  const { status, loading, busy, note, apply, reload } = useWarmupSchedule(nodeId, manage ? Math.max(1, slotCount) : slotCount);

  if (slotCount === 0 && !manage) return null;

  const enabled = status?.enabled === true;
  const current = enabled ? status : null;
  const preset = draftPreset ?? (current?.cron ? "custom" : String(current?.interval_mins ?? 240));
  const jitter = draftJitter ?? String(current?.jitter_mins ?? 0);
  const intervalText = draftInterval ?? String(current?.interval_mins ?? 240);
  const interval = Number(preset === "minutes" ? intervalText : preset);
  const cron = draftCron ?? current?.cron ?? "";
  const choice = target ?? (current && !current.all ? "keep" : "all");
  const all = choice === "all";
  const aliases = choice === "keep" ? current?.accounts ?? [] : selected;
  const custom = preset === "custom";
  const invalid = !custom && (!Number.isInteger(interval) || interval < 1 || interval > 10080)
    ? "请填写 1 到 10080 分钟的整数间隔。"
    : !jitter || !Number.isInteger(Number(jitter)) || Number(jitter) < 0 || Number(jitter) > 1440 ||
        (!custom && Number(jitter) >= interval)
      ? "随机延迟应为 0 到 1440 分钟的整数，且小于预热间隔。" : undefined;
  const blocked = invalid || (disabled ? "设备正在执行其他操作，完成后再试"
    : !slotCount ? "先添加隔离槽"
    : !all && aliases.length === 0 ? "先勾选要预热的账号"
      : custom && !/^\S+(?:[ \t]+\S+){4}$/.test(cron.trim()) ? "请填写五段 cron 表达式" : undefined);
  const frozen = disabled || loading || busy || !status;
  const enable = () => {
    const request: ScheduleWarmupEnableRequest = {
      node_id: nodeId, interval_mins: custom ? null : interval, jitter_mins: Number(jitter),
      cron: custom ? cron.trim() : null, aliases: all ? [] : [...aliases], all,
    };
    void apply(() => scheduleWarmupEnable(request), enabled ? "定时预热已更新" : "已开启定时预热");
  };

  return (
    <section aria-label="定时自动预热" style={BOX}>
      <div style={ROW}>
        <span style={{ fontWeight: 500 }}>定时自动预热</span>
        <span className={enabled ? "tag tag--ok" : "tag"}>
          {loading ? "读取中…" : !status ? "状态未知" : enabled ? "已开启" : "未开启"}
        </span>
        {!loading && !status && <Button onClick={reload}>重新读取</Button>}
        {status?.backend == null ? null : <span style={HINT}>{BACKEND_LABEL[status.backend]}</span>}
        {current === null ? null : (
          <span className="tabular-nums" style={HINT}>{scheduleText(current)}{current.jitter_mins ? "，最多延迟 " + current.jitter_mins + " 分钟" : ""}</span>
        )}
        {current?.next_run_at == null ? null : (
          <span className="tabular-nums" style={HINT}>
            下次运行 {formatLocalTime(current.next_run_at)}
          </span>
        )}
      </div>
      {current === null ? null : (
        <span className="truncate" style={HINT} title={targetText(current)}>
          目标：{targetText(current)}
        </span>
      )}
      {status?.warning == null ? null : (
        <span style={{ ...HINT, color: "var(--warn)" }} role="status">{status.warning}</span>
      )}
      <div style={ROW}>
        <label htmlFor={presetId} style={HINT}>间隔</label>
        <select id={presetId} name="warmup_interval" className="field-select" value={preset} disabled={frozen}
          onChange={(event) => setPreset(event.target.value)}>
          {!PRESETS.some(p => p.value === preset) && <option value={preset}>每 {preset} 分钟</option>}
          {PRESETS.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
        </select>
        {preset === "minutes" && <label className="inline-actions">
          <input type="number" min="1" max="10080" name="warmup_minutes" aria-label="预热间隔（分钟）"
            className="field-input short-number" value={intervalText} disabled={frozen}
            onChange={event => setIntervalText(event.target.value)} /> 分钟
        </label>}
        {custom ? (
          <>
            <label htmlFor={`${presetId}-cron`} style={HINT}>cron</label>
            <input id={`${presetId}-cron`} className="field-input mono" style={{ maxWidth: 180 }}
              type="text" value={cron} placeholder="0 */4 * * *" autoComplete="off"
              spellCheck={false} disabled={frozen}
              onChange={(event) => setCron(event.target.value)} />
          </>
        ) : null}
      </div>
      <label className="inline-actions">最多随机延迟
        <input type="number" min="0" max="1440" name="warmup_jitter" aria-label="最多随机延迟（分钟）"
          className="field-input short-number" value={jitter} disabled={frozen}
          onChange={event => setJitter(event.target.value)} /> 分钟
        <span style={HINT}>每次按计划触发后随机等待，填 0 可准时执行。</span>
      </label>
      {invalid && <p className="field-error" role="alert">{invalid}</p>}
      <div style={ROW} role="radiogroup" aria-label="预热目标">
        {current && !current.all && <label style={ROW}>
          <input type="radio" name={presetId+"-target"} checked={choice === "keep"} disabled={frozen}
            onChange={() => setTarget("keep")} />保留原账号
        </label>}
        <label style={ROW}>
          <input type="radio" name={`${presetId}-target`} checked={all} disabled={frozen} onChange={() => setTarget("all")} />
          <span>全部隔离运行槽</span>
        </label>
        <label style={ROW}>
          <input type="radio" name={`${presetId}-target`} checked={choice === "selected"} disabled={frozen} onChange={() => setTarget("selected")} />
          <span className="tabular-nums">当前勾选账号（{selected.length}）</span>
        </label>
      </div>
      <div style={ROW}>
        <Button variant="secondary" size="sm" disabled={frozen}
          {...reasonProps(blocked)} onClick={enable}>
          {busy ? "正在提交…" : enabled ? "更新定时预热" : "开启定时预热"}
        </Button>
        {enabled ? (
          <Button variant="ghost" size="sm" disabled={frozen}
            onClick={() => void apply(() => scheduleWarmupDisable(nodeId), "已停用定时预热")}>
            停用定时预热
          </Button>
        ) : null}
        {note === null ? null : (
          <span className={note.tone === "ok" ? "tag tag--ok" : "tag tag--warn"} role="status">{note.text}</span>
        )}
      </div>
    </section>
  );
}
