import type { AccountScope, AccountsListData, CodexQuotaEntry, DesktopPreferences, DeviceConnectivity, DeviceState, DoctorData, HostInfo, ManagedNode, OperationRecord, QuotaData, StatusData } from "../types";

export const DEMO_ACCOUNT_EMAIL = "primary@example.com";
export const DEMO_AGY_EMAIL = "studio@example.com";
export const DEMO_MAGPIE_GATEWAY = "http://127.0.0.1:3425/v1";
export const DEMO_MAGPIE_GATEWAY_NAME = "本机网关";
export const DEMO_SHARED_GATEWAY = "http://10.20.0.5:3425/v1";
export const DEMO_SHARED_GATEWAY_NAME = "Office 共享";
/** 探测演示里的 harness 分布：既有无 agent 的机器，也有只有 codex 且缺 acct 的机器。 */
export const DEMO_HARNESSES: Record<string, string[]> = {
  local: ["codex", "agy"],
  "wsl:Ubuntu": ["codex", "agy"],
  "ssh:office-linux": [],
  "ssh:lab-win": ["agy"],
  "ssh:new-lab": ["codex"],
};
export const DEMO_ANNOTATIONS_PATH = "C:\\Users\\demo\\AppData\\Local\\AccountSwitcher\\magpie-annotations.toml";
export const DEMO_PICKED_FILE = "C:\\Users\\demo\\.local\\bin\\acct.exe";
export const DEMO_PICKED_DIRECTORY =
  "C:\\Users\\demo\\AppData\\Local\\Google\\Chrome\\User Data\\Profile 1";

export const DEMO_ANNOTATIONS_TOML = `# Magpie 本地倍率标注（桌面端可编辑）
[[annotations]]
model = "gemini-4-carbon"
multiplier = "0.5x"
promo_until = "2026-12-31"
note = "年度活动期"

[[annotations]]
model = "gpt-5.2-codex"
multiplier = "1x"
`;

export interface DemoNodeState {
  node: ManagedNode;
  host: HostInfo | null;
  reachable: boolean;
  error: string | null;
  status: StatusData;
  quota: QuotaData;
  accounts: AccountsListData;
  doctor: DoctorData;
  /** 无头账号根目录：Wave 3 的作业绑定与会话续聊按它拼演示路径。 */
  headless_root: string;
}

export interface DemoState {
  nodes: ManagedNode[];
  nodeStates: Map<string, DemoNodeState>;
  preferences: DesktopPreferences;
  operations: OperationRecord[];
  annotationsByPath: Map<string, string>;
  /** 已经一键装过 acct 的候选设备：探测据此改口，不必真的存在节点状态。 */
  installedAcct: Set<string>;
}

export function iso(offsetSeconds = 0): string {
  return new Date(Date.now() + offsetSeconds * 1000).toISOString();
}

export function quotaWindow(remaining_pct: number, reset_in_secs: number) {
  return { remaining_pct, reset_at: iso(reset_in_secs), reset_in_secs };
}

export function codexEntry(
  alias: string,
  scope: AccountScope,
  codex_home: string,
  remaining: [number, number],
  source: CodexQuotaEntry["source"],
): CodexQuotaEntry {
  return {
    alias,
    scope,
    codex_home,
    email: `${alias}@example.com`,
    plan: "plus",
    source,
    snapshot_at: iso(-180),
    ordinary_usage_allowed: true,
    rate_limit_reset_credits: source === "rollout_cache" || alias === "desktop" ? null : alias === "primary" && scope === "desktop"
      ? { available_count: 2, credits: [{ name: "额度重置卡", expires_at: iso(7 * 86400) }] }
      : { available_count: 0, credits: [] },
    windows: {
      "5h": quotaWindow(remaining[0], 5400),
      "7d": quotaWindow(remaining[1], 3 * 86400),
    },
    fallback_reason:
      source === "rollout_cache" ? "实时额度查询失败，改用了最近会话记录" : null,
    error: null,
  };
}
export function demoConnectivity(state: DeviceState, summary: string | null = null): DeviceConnectivity {
  return { state, summary, technical_details: null };
}
