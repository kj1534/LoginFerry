import type { HostInfo, StatusData, DoctorData, AccountsData } from "./types";
import type { QuotaData, MagpieQuotaData } from "./quotaTypes";

/* ------------------------------------------------------------------ */
/* acct-transport：节点、发现与多端聚合                                  */
/* ------------------------------------------------------------------ */

export interface NodeTargetLocal {
  kind: "local";
}

export interface NodeTargetSsh {
  kind: "ssh";
  host: string;
  user?: string;
}

export interface NodeTargetWsl {
  kind: "wsl";
  distribution: string;
  user?: string;
}

export type NodeTarget = NodeTargetLocal | NodeTargetSsh | NodeTargetWsl;

export interface ManagedNode {
  id: string;
  name: string;
  target: NodeTarget;
  acct_bin?: string;
  os_hint?: string;
  enabled: boolean;
  group?: string;
}

export interface DiscoveryCandidate {
  id: string;
  name: string;
  target: NodeTarget;
}

export type DeviceState = "ready" | "missing_acct" | "unreachable" | "acct_error";

export interface TechnicalDetails {
  message: string;
  http_status: number | null;
  exit_code: number | null;
  stdout: string | null;
  stderr: string | null;
}

export interface DeviceConnectivity {
  state: DeviceState;
  summary: string | null;
  technical_details: TechnicalDetails | null;
}

export interface UpsertNodeResult {
  rejected_probe?: ProbeCandidateResult | null;
  nodes: ManagedNode[];
  snapshot: NodeSnapshot | null;
}

export interface ProbeCandidateResult {
  connectivity: DeviceConnectivity | null;
  candidate: DiscoveryCandidate;
  ok: boolean;
  os: string | null;
  arch?: string | null;
  acct_available: boolean;
  acct_version: string | null;
  acct_bin_hint: string | null;
  /** 该设备上找到的 agent harness（`codex` / `agy`），与 `acct_available` 无关。 */
  harnesses?: string[];
  error: string | null;
}

export interface InstallAcctRequest {
  candidate: DiscoveryCandidate;
  os?: string | null;
  arch?: string | null;
  repo?: string | null;
  tag?: string | null;
}

export interface InstallAcctError {
  code: "release_asset_unavailable" | "download_failed" | "install_command_failed" | "install_failed";
  message: string;
  technical_details: TechnicalDetails;
}

export interface InstallAcctResult {
  installed_path: string;
  version: string | null;
  probe: ProbeCandidateResult;
  asset: string;
  sha256: string;
}

/**
 * 单次 `acct` 调用在某个节点上的结果。
 *
 * `ok` 为 `false` 时可能仍然带着 `data`：部分失败（退出码 5）会返回已成功的条目，
 * 只有完全失败或传输层失败时 `data` 才是 `null`。
 */
export interface NodeCallOutcome<T> {
  ok: boolean;
  data: T | null;
  error: string | null;
  exit_code: number | null;
}

export interface NodeSnapshot {
  /** 前端上次读取失败时保留的只读记录。 */
  refreshError?: string;
  /** 仅刷新状态时，保留原额度观测时间。null 表示尚无读数。 */
  retainedQuotaAt?: string | null;
  connectivity: DeviceConnectivity;
  node: ManagedNode;
  reachable: boolean;
  host: HostInfo | null;
  status: NodeCallOutcome<StatusData>;
  quota: NodeCallOutcome<QuotaData>;
  accounts: NodeCallOutcome<AccountsData>;
  doctor: NodeCallOutcome<DoctorData>;
}

export interface FleetSummary {
  total_nodes: number;
  online_nodes: number;
  pending_recovery_nodes: number;
  codex_slots_count: number;
  agy_accounts_count: number;
}

export interface FleetSnapshot {
  nodes: NodeSnapshot[];
  summary: FleetSummary;
  generated_at: string;
  /** 按唯一网关去重后的额度；缺失或为空时退回逐设备的 `quota.magpie`。 */
  magpie_gateways?: FleetMagpieGateway[];
}

/** 一台或多台设备共享的同一个 Magpie 网关；回环网关按设备各算一个。 */
export interface FleetMagpieGateway {
  /** 去重键：非回环地址为归一化 URL，回环地址为 `nodeId::URL`。 */
  key: string;
  gateway: string;
  gateway_name?: string | null;
  loopback: boolean;
  /** 配置里指向该网关的设备 id。 */
  node_ids: string[];
  queried_node_id: string | null;
  data: MagpieQuotaData;
}
