// 定时预热的展示文案：间隔预设、调度后端名称与「当前计划」的一句话描述。

import type { ScheduleBackend, ScheduleWarmupData } from "../lib/types";

export const PRESETS = [
  { value: "60", label: "每 60 分钟" },
  { value: "180", label: "每 3 小时" },
  { value: "240", label: "每 4 小时" },
  { value: "300", label: "每 5 小时" },
  { value: "720", label: "每 12 小时" },
  { value: "minutes", label: "自定义分钟数" },
  { value: "custom", label: "自定义 cron" },
] as const;

export const BACKEND_LABEL: Record<ScheduleBackend, string> = {
  schtasks: "Windows 计划任务", systemd_user: "systemd 用户定时器", crontab: "用户 crontab",
};

/** 当前计划：`每 N 分钟`，或直接给 cron 表达式。 */
export function scheduleText(data: ScheduleWarmupData): string {
  const cron = data.cron?.trim() ?? "";
  if (cron !== "") return `cron ${cron}`;
  return data.interval_mins == null ? "间隔未知" : `每 ${data.interval_mins} 分钟`;
}

export function targetText(data: ScheduleWarmupData): string {
  if (data.all) return "全部隔离运行槽";
  return data.accounts.length === 0 ? "未指定账号" : data.accounts.join("、");
}
