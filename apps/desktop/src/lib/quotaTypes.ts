import type { ErrorInfo, AccountProvider, AccountScope, ServiceHealth } from "./types";
import type { SessionSummary } from "./wave3Types";

/** `SwitchScope` 在 Rust 中使用 `rename_all = "kebab-case"`。 */
export type SwitchScope = "desktop" | "headless-default";

export type StateBackend = "sqlite" | "json";

export interface SwitchData {
  dry_run: boolean;
  provider: AccountProvider;
  target_alias: string;
  scope: SwitchScope | null;
  state_backend: StateBackend | null;
  actions: string[];
  rollback_available: boolean;
  sessions?: SessionSummary[];
}

export interface RecoverData {
  provider: AccountProvider;
  recovered: boolean;
  status: string;
  message: string;
  details: unknown;
}

export type ServiceAction =
  | "status"
  | "start"
  | "stop"
  | "restart"
  | "logs"
  | "upgrade"
  | "enable_linger";

export interface SourceOwnerCandidate {
  owner: string;
  alias: string | null;
  email: string | null;
  local_projects: number;
  remote_projects: number;
}

export interface ServiceData {
  action: ServiceAction;
  service: ServiceHealth;
  version: string | null;
  logs: string[];
  /** Rust 侧 `skip_serializing_if = "Option::is_none"`，因此缺失即无详情。 */
  details?: unknown;
}

export interface QuotaData {
  codex_error?: ErrorInfo;
  agy_error?: ErrorInfo;
  codex: CodexQuotaEntry[];
  agy: AgyQuotaEntry[];
  magpie: MagpieQuotaData | null;
  /** 一次查询拿到的全部网关；`magpie` 是其中第一个，字段为空表示只有一个。 */
  magpie_gateways?: MagpieQuotaData[];
}

export type QuotaQuery =
  | { provider: "codex"; scope: AccountScope; alias: string }
  | { provider: "agy"; alias: string }
  | { provider: "magpie" };

export type CodexQuotaSource = "live_rpc" | "live_http" | "rollout_cache";

/** 上游给出的可用数量独立于明细条数。仅展示，不兑换。 */
export interface RateLimitResetCredits {
  available_count: number;
  credits: { name: string; expires_at: string | null }[] | null;
}

export interface CodexQuotaEntry {
  rate_limit_reset_credits?: RateLimitResetCredits | null;
  alias: string;
  scope: AccountScope;
  codex_home: string;
  email: string | null;
  plan: string | null;
  source: CodexQuotaSource;
  snapshot_at: string | null;
  ordinary_usage_allowed: boolean | null;
  windows: CodexQuotaWindows;
  fallback_reason: string | null;
  error: ErrorInfo | null;
}

/** Rust 侧字段带 `#[serde(rename = "5h")]` / `#[serde(rename = "7d")]`。 */
export interface CodexQuotaWindows {
  "5h": QuotaWindow | null;
  "7d": QuotaWindow | null;
}

export interface QuotaWindow {
  remaining_pct: number;
  reset_at: string | null;
  reset_in_secs: number | null;
}

export type AgyQuotaSource = "agy_usage_cli" | "project_billing";

export interface AgyQuotaEntry {
  alias: string;
  active: boolean;
  source: AgyQuotaSource;
  agy_version: string | null;
  snapshot_at: string | null;
  buckets: AgyQuotaBuckets;
  error: ErrorInfo | null;
  auth_method?: string | null;
  project_id?: string | null;
  location?: string | null;
  user_tier?: string | null;
  billing_note?: string | null;
}

export interface AgyQuotaBuckets {
  gemini_5h: QuotaWindow | null;
  gemini_weekly: QuotaWindow | null;
  third_party_5h: QuotaWindow | null;
  third_party_weekly: QuotaWindow | null;
}

export interface MagpieQuotaData {
  gateway: string;
  gateway_name?: string | null;
  models: string[];
  quotas: MagpieProviderQuota[];
  annotations: MagpieAnnotation[];
  error: ErrorInfo | null;
}

export interface MagpieProviderQuota {
  provider: string;
  name: string;
  kind: string;
  plan: string | null;
  read_at: string | null;
  windows: MagpieWindow[];
  error: ErrorInfo | null;
}

export interface MagpieWindow {
  name: string;
  used: number | null;
  remaining: number | null;
  limit: number | null;
  unit: string;
  display: string;
  resets_at: string | null;
  aside: boolean;
}

export type MagpieAnnotationSource = "annotated";

export interface MagpieAnnotation {
  model: string;
  multiplier: string;
  promo_until: string | null;
  note: string | null;
  source: MagpieAnnotationSource;
}
