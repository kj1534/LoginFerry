// Wave 3 演示适配：定时预热、作业绑定、唤醒计划与会话续聊的样例数据；只服务浏览器预览。
// 定时预热状态保存在模块级 Map 里，页面生命周期内开关状态保持不变。

import { restartCommand, resumeCommand } from "./sessionCommand";
import type {
  AccountEntry, AccountProvider, AgyQuotaEntry, DeviceConnectivity, JobBinding, JobResumePlan, JobsListData,
  NodeCallOutcome, ScheduleBackend, ScheduleWarmupData, ScheduleWarmupEnableRequest,
  SessionSummary, WakeupAccountStatus, WakeupPlanData,
} from "./types";

/** 演示适配器需要知道的最小设备事实：不复制 `acct` 的判定规则。 */
export interface Wave3NodeFacts {
  node_id: string; connectivity: DeviceConnectivity; os: string | null;
  codex_aliases: readonly string[]; agy_aliases: readonly string[];
  headless_root: string;
}

const CODEX_JOB = "codex-job-1", AGY_JOB = "agy-job-1";
const AGY_CONVERSATION = "9f2c1a7e-agy", AGY_INTERRUPTED = "41c8b0d2-agy";
const TIMEOUT = "command timed out after 30s";

const iso = (offsetSeconds = 0): string => new Date(Date.now() + offsetSeconds * 1000).toISOString();
const ok = <T>(data: T): NodeCallOutcome<T> => ({ ok: true, data, error: null, exit_code: 0 });
const fail = <T>(error: string): NodeCallOutcome<T> => ({ ok: false, data: null, error, exit_code: null });

const schedules = new Map<string, ScheduleWarmupData>();

const NO_SCHEDULE: ScheduleWarmupData = {
  enabled: false, backend: null, task_name: null, interval_mins: null, cron: null, all: false,
  accounts: [], next_run_at: null, last_run_at: null, command: null, warning: null };

const backendOf = (os: string | null): ScheduleBackend =>
  os === "windows" ? "schtasks" : os === "linux" ? "systemd_user" : "crontab";

/** WSL 端预置一份已开启的定时预热，界面一打开就能看到开启态与下次触发时间。 */
function scheduleOf(facts: Wave3NodeFacts): ScheduleWarmupData {
  const cached = schedules.get(facts.node_id);
  if (cached !== undefined) return cached;
  const seeded: ScheduleWarmupData = facts.node_id === "wsl:Ubuntu"
    ? { ...NO_SCHEDULE, enabled: true, backend: backendOf(facts.os), task_name: "acct-warmup.timer",
        interval_mins: 240, all: true, next_run_at: iso(240 * 60), last_run_at: iso(-1800),
        command: "acct warmup --all" }
    : { ...NO_SCHEDULE };
  schedules.set(facts.node_id, seeded);
  return seeded;
}

export function scheduleStatus(facts: Wave3NodeFacts): NodeCallOutcome<ScheduleWarmupData> {
  return facts.connectivity.state === "ready" ? ok(scheduleOf(facts)) : fail(TIMEOUT);
}

export function scheduleEnable(
  facts: Wave3NodeFacts,
  request: ScheduleWarmupEnableRequest,
): NodeCallOutcome<ScheduleWarmupData> {
  if (facts.connectivity.state !== "ready") return fail(TIMEOUT);
  if ((request.interval_mins == null) === (request.cron == null)
    || (request.interval_mins != null && (!Number.isInteger(request.interval_mins) || request.interval_mins < 1))
    || (request.cron != null && request.cron.trim().split(/\s+/).length !== 5)
    || request.all === !!request.aliases.length || request.aliases.some(alias => !facts.codex_aliases.includes(alias)))
    return { ...fail<ScheduleWarmupData>("请检查预热间隔和账号范围"), exit_code: 2 };
  const previous = scheduleOf(facts);
  const interval = request.cron === null ? (request.interval_mins ?? previous.interval_mins ?? 240) : null;
  const accounts = request.all ? [] : [...request.aliases];
  const next: ScheduleWarmupData = {
    ...previous, enabled: true, backend: backendOf(facts.os), interval_mins: interval, jitter_mins: request.jitter_mins ?? 0,
    task_name: previous.task_name ?? (facts.os === "windows" ? "AccountSwitcher-Warmup" : "acct-warmup.timer"),
    cron: request.cron, all: request.all, accounts,
    next_run_at: iso((interval ?? 240) * 60),
    command: request.all ? "acct warmup --all" : `acct warmup ${accounts.join(" ")}`.trim(),
    // 远端设备的定时任务只在设备在线时才会触发，这里如实提示。
    warning: facts.node_id.startsWith("ssh:") ? "设备离线期间不会触发预热" : null,
  };
  schedules.set(facts.node_id, next);
  return ok(next);
}

export function scheduleDisable(facts: Wave3NodeFacts): NodeCallOutcome<ScheduleWarmupData> {
  if (facts.connectivity.state !== "ready") return fail(TIMEOUT);
  const next: ScheduleWarmupData = { ...scheduleOf(facts), enabled: false, next_run_at: null, warning: null };
  schedules.set(facts.node_id, next);
  return ok(next);
}

function bindingsOf(facts: Wave3NodeFacts): JobBinding[] {
  const [codex = null] = facts.codex_aliases;
  const [agy = null] = facts.agy_aliases;
  const root = facts.headless_root;
  return [
    ...(codex === null ? [] : [{
      job_id: CODEX_JOB, provider: "codex" as const, alias: codex, home_dir: `${root}/${codex}`,
      sub: null, credential_id: null, created_at: iso(-7200),
      resume_command: resumeCommand(null, "codex", CODEX_JOB), restart_hint: null,
    }]),
    ...(agy === null ? [] : [{
      job_id: AGY_JOB, provider: "agy" as const, alias: agy, home_dir: `${root}/${agy}`,
      sub: "google-sub", credential_id: agy, created_at: iso(-5400),
      resume_command: null, restart_hint: null,
    }]),
  ];
}

export function jobsListOutcome(facts: Wave3NodeFacts, limit: number | null): NodeCallOutcome<JobsListData> {
  if (facts.connectivity.state !== "ready") return fail(TIMEOUT);
  const all = bindingsOf(facts);
  return ok({ bindings: limit === null ? all : all.slice(0, Math.max(limit, 0)) });
}

/** Codex 数据目录互不相通，跨号只能重开；AGY 会话不绑定账号，可以直接续聊。 */
function planOf(binding: JobBinding, alternative: string | null): JobResumePlan {
  const codex = binding.provider === "codex";
  return {
    job_id: binding.job_id, provider: binding.provider, alias: binding.alias,
    home_dir: binding.home_dir, created_at: binding.created_at, slot_available: !codex,
    remaining_pct: codex ? 0 : 62.5, earliest_reset_at: codex ? iso(1200) : null,
    wait_secs: codex ? 1200 : null, alternative_alias: codex ? alternative : null,
    resume_command: binding.resume_command ?? "",
    restart_hint: restartCommand(null, binding.provider, binding.job_id, alternative),
  };
}

export function jobsResumeOutcome(
  facts: Wave3NodeFacts,
  jobId: string, offline = false,
): NodeCallOutcome<JobResumePlan> {
  if (facts.connectivity.state !== "ready") return fail(TIMEOUT);
  const binding = bindingsOf(facts).find((item) => item.job_id === jobId);
  if (binding === undefined) return fail(`没有找到作业 ${jobId}`);
  return ok(planOf(binding, offline ? null : facts.codex_aliases[1] ?? null));
}

export function wakeupPlanOutcome(facts: Wave3NodeFacts, offline = false): NodeCallOutcome<WakeupPlanData> {
  if (facts.connectivity.state !== "ready") return fail(TIMEOUT);
  const [, codexAlt = null] = facts.codex_aliases;
  const [agy = null] = facts.agy_aliases;
  const jobs = bindingsOf(facts).map((binding) => planOf(binding, offline ? null : codexAlt));
  const earliest = jobs.find((job) => job.earliest_reset_at !== null)?.earliest_reset_at ?? null;
  const accounts: WakeupAccountStatus[] = [
    { provider: "codex", alias: codexAlt ?? "primary", scope: "headless", available: true,
      remaining_pct: 75, reset_at: iso(1200), reset_in_secs: 1200 },
    ...(agy === null ? [] : [{ provider: "agy" as const, alias: agy, scope: null, available: true,
      remaining_pct: 62.5, reset_at: null, reset_in_secs: null }]),
  ];
  return ok({ jobs, accounts: offline ? accounts.filter(a => a.provider === "codex") : accounts, earliest_reset_at: earliest, wait_secs: earliest === null ? null : 1200 });
}

/** 活跃会话样例：一条正常 AGY 会话、一条被中断的 AGY 会话、一条 Codex 绑定作业。 */
export function demoSessions(
  facts: Wave3NodeFacts,
  provider: AccountProvider | null = null,
): SessionSummary[] {
  if (facts.connectivity.state !== "ready") return [];
  const [codex = null] = facts.codex_aliases;
  const [agy = null] = facts.agy_aliases;
  const projectDir = facts.headless_root.replace(/\/\.codex-accounts$/, "/projects/cospan");
  const sessions: SessionSummary[] = [];
  if (agy !== null) {
    sessions.push({ provider: "agy", pid: 5124, cwd: projectDir, conversation_id: AGY_CONVERSATION,
      title: "梳理切号流程", interrupted: false, resume_command: `agy --conversation ${AGY_CONVERSATION}` });
    sessions.push({ provider: "agy", pid: null, cwd: null, conversation_id: AGY_INTERRUPTED,
      title: null, interrupted: true, resume_command: null });
  }
  if (codex !== null) {
    sessions.push({ provider: "codex", pid: null, cwd: `${facts.headless_root}/${codex}`,
      job_id: CODEX_JOB, alias: codex, interrupted: false,
      resume_command: resumeCommand(null, "codex", CODEX_JOB), restart_hint: null });
  }
  return provider === null ? sessions : sessions.filter((session) => session.provider === provider);
}

/** GCP 计费兜底的 AGY 账号：与普通账号并列展示，便于预览按计费方式区分。 */
export const GCP_FALLBACK_ALIAS = "gcp-fallback";

const BUSINESS_BILLING = {
  auth_method: "business", project_id: "my-gcp-project", location: "global", user_tier: "business",
} as const;

export function gcpFallbackAccount(): AccountEntry {
  return { provider: "agy", alias: GCP_FALLBACK_ALIAS, scope: null, codex_home: null,
    email: "billing@example.com", active: false, ...BUSINESS_BILLING };
}

export function gcpFallbackQuota(): AgyQuotaEntry {
  return {
    alias: GCP_FALLBACK_ALIAS, active: false, source: "project_billing", agy_version: null,
    snapshot_at: iso(-300),
    // 与 `quota.rs` 的 business 账号一致：没有消费级窗口，四个桶全空。
    buckets: { gemini_5h: null, gemini_weekly: null, third_party_5h: null, third_party_weekly: null },
    error: null, ...BUSINESS_BILLING, billing_note: "GCP project billing (fallback)",
  };
}
