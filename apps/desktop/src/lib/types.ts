// 前端契约层：字段名与 Rust 侧 serde 序列化格式逐字对齐。
//
// 对照来源：
//   - crates/acct-protocol/src/{envelope,operations,quota}.rs（snake_case）
//   - crates/acct-transport/src/{lib,client,discovery,fleet,chrome}.rs（snake_case）
//   - apps/desktop/src-tauri/src/{store,commands}.rs（桌面端自有类型）
//
// Rust 中标注了 `skip_serializing_if = "Option::is_none"` 的字段在 JSON 里会整体缺失，
// 因此这里使用可选属性（`field?: T`）；其余 `Option<T>` 字段会显式序列化为 `null`。

/* ------------------------------------------------------------------ */
/* acct-protocol：共享信封与 Provider 输出                              */
/* ------------------------------------------------------------------ */

import type { CodexQuotaWindows } from "./quotaTypes";
export type * from "./quotaTypes";
export type * from "./nodeTypes";
export type * from "./desktopTypes";
import type { SessionSummary } from "./wave3Types";

export type {
  JobBinding,
  JobResumePlan,
  JobsListData,
  ScheduleBackend,
  ScheduleWarmupData,
  ScheduleWarmupEnableRequest,
  SessionSummary,
  WakeupAccountStatus,
  WakeupPlanData,
} from "./wave3Types";

export interface HostInfo {
  hostname: string;
  os: string;
  arch: string;
}

export interface ErrorInfo {
  code: string;
  message: string;
  details: unknown;
}

export type AccountProvider = "codex" | "agy";

export type AccountScope = "desktop" | "headless";

export interface StatusData {
  cli_version?: string | null;
  providers: StatusProviders;
  recovery_required: boolean;
  pending_transactions: PendingTransaction[];
  services: ServiceHealth[];
  processes: ProcessHealth[];
  active_sessions?: SessionSummary[];
}

export interface StatusProviders {
  codex: CodexStatus;
  agy: AgyStatus;
  magpie: MagpieStatus;
}

export interface CodexStatus {
  active: string | null;
  headless_slots: HeadlessSlot[];
}

export interface HeadlessSlot {
  alias: string;
  codex_home: string;
}

export interface AgyStatus {
  active: string | null;
  linger_enabled?: boolean | null;
}

export interface MagpieStatus {
  configured: boolean | null;
  gateway: string | null;
  error: ErrorInfo | null;
  /** Rust 侧 `skip_serializing_if = "Vec::is_empty"`：没有配置多个网关时整体缺失。 */
  gateways?: MagpieGatewayRef[];
}

/** 状态查询里的一个 Magpie 网关；`name` 来自配置里的网关别名。 */
export interface MagpieGatewayRef {
  url: string;
  name?: string;
}

export interface PendingTransaction {
  provider: AccountProvider;
  id: string;
  stage: string;
}

export interface ServiceHealth {
  name: string;
  running: boolean;
}

export interface ProcessHealth {
  name: string;
  running: boolean;
  pids: number[];
}

export interface DoctorData {
  checks: DoctorCheck[];
}

export type DoctorCheckKind =
  | "codex_binary"
  | "codex_version"
  | "agy_binary"
  | "agy_version"
  | "headless_codex_config"
  | "desktop_sqlite_schema"
  | "pi_magpie_config"
  | "legacy_conflicts"
  | "pending_transactions";

export type CheckStatus = "pass" | "fail" | "skipped";

export interface DoctorCheck {
  check: DoctorCheckKind;
  status: CheckStatus;
  message: string;
  details: unknown;
}

export interface WarmupData {
  results: WarmupResult[];
}

export interface WarmupResult {
  alias: string;
  windows: CodexQuotaWindows;
  error: ErrorInfo | null;
}

/** `AccountsData` 在 Rust 中是 `#[serde(untagged)]`，列表与动作两种形态靠字段区分。 */
export type AccountsData = AccountsListData | AccountActionData;

export interface AccountsListData {
  accounts: AccountEntry[];
}

export interface AccountEntry {
  provider: AccountProvider;
  alias: string;
  scope: AccountScope | null;
  codex_home: string | null;
  email: string | null;
  active: boolean;
  auth_method?: string | null;
  project_id?: string | null;
  location?: string | null;
  user_tier?: string | null;
}

export type AccountAction = "login" | "save" | "import" | "verify" | "rename" | "remove";

export interface AccountActionData {
  action: AccountAction;
  provider: AccountProvider;
  alias: string;
  scope: AccountScope | null;
  previous_alias: string | null;
  verified: boolean | null;
  action_required?: boolean | null;
  action_url?: string | null;
  action_email?: string | null;
}

/** untagged 联合的判别式：只有列表形态带 `accounts` 数组。 */
export function isAccountsList(data: AccountsData): data is AccountsListData {
  return "accounts" in data;
}
