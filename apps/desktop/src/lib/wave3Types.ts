// Wave 3 新增前后端共享类型：保持与 `crates/acct-protocol` 与 `src-tauri` 逐字对齐。

import type { AccountProvider, AccountScope } from "./types";

export type ScheduleBackend = "schtasks" | "systemd_user" | "crontab";

export interface ScheduleWarmupData {
  jitter_mins?: number;
  enabled: boolean;
  backend?: ScheduleBackend | null;
  task_name?: string | null;
  interval_mins?: number | null;
  cron?: string | null;
  all: boolean;
  accounts: string[];
  next_run_at?: string | null;
  last_run_at?: string | null;
  command?: string | null;
  warning?: string | null;
}

export interface ScheduleWarmupEnableRequest {
  jitter_mins?: number;
  node_id: string;
  interval_mins: number | null;
  cron: string | null;
  aliases: string[];
  all: boolean;
}

export interface SessionSummary {
  provider: AccountProvider;
  pid?: number | null;
  cwd?: string | null;
  conversation_id?: string | null;
  title?: string | null;
  job_id?: string | null;
  alias?: string | null;
  resume_command?: string | null;
  restart_hint?: string | null;
  interrupted: boolean;
}

export interface JobBinding {
  job_id: string;
  provider: AccountProvider;
  alias: string;
  home_dir: string;
  sub?: string | null;
  credential_id?: string | null;
  created_at: string;
  resume_command?: string | null;
  restart_hint?: string | null;
}

export interface JobsListData {
  bindings: JobBinding[];
}

export interface WakeupAccountStatus {
  provider: AccountProvider;
  alias: string;
  scope?: AccountScope | null;
  available: boolean;
  remaining_pct?: number | null;
  reset_at?: string | null;
  reset_in_secs?: number | null;
  error?: string | null;
}

export interface JobResumePlan {
  job_id: string;
  provider: AccountProvider;
  alias: string;
  home_dir: string;
  created_at: string;
  slot_available: boolean;
  remaining_pct?: number | null;
  earliest_reset_at?: string | null;
  wait_secs?: number | null;
  resume_command: string;
  restart_hint?: string | null;
  alternative_alias?: string | null;
}

export interface WakeupPlanData {
  jobs: JobResumePlan[];
  accounts: WakeupAccountStatus[];
  earliest_reset_at?: string | null;
  wait_secs?: number | null;
}
