// 桌面 IPC 客户端：参数键一律使用 snake_case，与 `src-tauri` 声明一致。

import { ipcCall as call } from "./ipc";
import type {
  DoctorData, QuotaData, QuotaQuery, AccountImportRequest, AccountProvider, AccountRemoveRequest, AccountRenameRequest,
  AccountSaveRequest, AccountVerifyRequest, AccountsData, ChromeOpenRequest, ChromeOpenResult,
  ChromeProfileInfo, DesktopPreferences, DiscoveryCandidate, FleetSnapshot, InstallAcctRequest,
  InstallAcctResult, LocalAcctProbe, MagpieAnnotationsSaveRequest,
  MagpieAnnotationsState, ManagedNode, NodeCallOutcome, NodeSnapshot, OperationRecord,
  PickFilesystemPathRequest, ProbeCandidateResult, RecoverData, ServiceAgyRequest,
  ServiceCodexRequest, ServiceData, SwitchAgyRequest, SwitchCodexRequest, SwitchData,
  TerminalOpenRequest, UpsertNodeResult, WarmupData, WarmupRequest,
} from "./types";

export {
  jobsList, jobsResume, scheduleWarmupDisable, scheduleWarmupEnable,
  scheduleWarmupStatus, wakeupPlan,
} from "./apiWave3";

/* ---------------------------- 节点与发现 ---------------------------- */

export function listNodes(): Promise<ManagedNode[]> {
  return call<ManagedNode[]>("list_nodes");
}

export function upsertNode(node: ManagedNode): Promise<UpsertNodeResult> {
  return call<UpsertNodeResult>("upsert_node", { node });
}

export function deleteNode(node_id: string): Promise<ManagedNode[]> {
  return call<ManagedNode[]>("delete_node", { node_id });
}

export function discoverNodes(): Promise<DiscoveryCandidate[]> {
  return call<DiscoveryCandidate[]>("discover_nodes");
}

export function probeNodes(candidates: DiscoveryCandidate[]): Promise<ProbeCandidateResult[]> {
  return call<ProbeCandidateResult[]>("probe_nodes", { candidates });
}

export function importDiscoveredNodes(
  candidates: ProbeCandidateResult[],
): Promise<ManagedNode[]> {
  return call<ManagedNode[]>("import_discovered_nodes", { candidates });
}

export function installSource(os: string, arch: string): Promise<string | null> {
  return call<string | null>("install_source", { os, arch });
}

export function installRemoteAcct(request: InstallAcctRequest): Promise<InstallAcctResult> {
  return call<InstallAcctResult>("install_remote_acct", { request });
}

/* ------------------------ 多端刷新与操作 ------------------------ */

export function fleetRefresh(): Promise<FleetSnapshot> {
  return call<FleetSnapshot>("fleet_refresh");
}

export function refreshNode(node_id: string): Promise<NodeSnapshot> {
  return call<NodeSnapshot>("refresh_node", { node_id });
}

export function refreshNodeState(node_id: string): Promise<NodeSnapshot> {
  return call<NodeSnapshot>("refresh_node_state", { node_id });
}

export function queryQuota(expected_node: ManagedNode, query: QuotaQuery): Promise<NodeCallOutcome<QuotaData>> {
  return call<NodeCallOutcome<QuotaData>>("query_quota", { expected_node, query });
}

export function queryDoctor(expected_node: ManagedNode): Promise<NodeCallOutcome<DoctorData>> {
  return call<NodeCallOutcome<DoctorData>>("query_doctor", { expected_node });
}

export function warmupCodex(request: WarmupRequest): Promise<NodeCallOutcome<WarmupData>> {
  return call<NodeCallOutcome<WarmupData>>("warmup_codex", { request });
}

export function switchCodex(request: SwitchCodexRequest): Promise<NodeCallOutcome<SwitchData>> {
  return call<NodeCallOutcome<SwitchData>>("switch_codex", { request });
}

export function switchAgy(request: SwitchAgyRequest): Promise<NodeCallOutcome<SwitchData>> {
  return call<NodeCallOutcome<SwitchData>>("switch_agy", { request });
}

export function recoverNode(
  node_id: string,
  provider: AccountProvider | null,
): Promise<NodeCallOutcome<RecoverData>> {
  return call<NodeCallOutcome<RecoverData>>("recover_node", { node_id, provider });
}

export function serviceAgy(request: ServiceAgyRequest): Promise<NodeCallOutcome<ServiceData>> {
  return call<NodeCallOutcome<ServiceData>>("service_agy", { request });
}

export function serviceCodex(request: ServiceCodexRequest): Promise<NodeCallOutcome<ServiceData>> {
  return call<NodeCallOutcome<ServiceData>>("service_codex", { request });
}

/* ---------------------------- 账号槽位 ---------------------------- */

export function listNodeAccounts(expected_node: ManagedNode): Promise<NodeCallOutcome<AccountsData>> {
  return call<NodeCallOutcome<AccountsData>>("list_node_accounts", { expected_node });
}

export function accountLogin(
  expected_node: ManagedNode, request: AccountSaveRequest,
): Promise<NodeCallOutcome<null>> {
  return call<NodeCallOutcome<null>>("account_login", { expected_node, request });
}

export function accountSave(
  request: AccountSaveRequest,
): Promise<NodeCallOutcome<AccountsData>> {
  return call<NodeCallOutcome<AccountsData>>("account_save", { request });
}

export function accountImport(
  request: AccountImportRequest,
): Promise<NodeCallOutcome<AccountsData>> {
  return call<NodeCallOutcome<AccountsData>>("account_import", { request });
}

export function accountVerify(
  request: AccountVerifyRequest,
): Promise<NodeCallOutcome<AccountsData>> {
  return call<NodeCallOutcome<AccountsData>>("account_verify", { request });
}

export function accountRename(
  request: AccountRenameRequest,
): Promise<NodeCallOutcome<AccountsData>> {
  return call<NodeCallOutcome<AccountsData>>("account_rename", { request });
}

export function accountRemove(
  request: AccountRemoveRequest,
): Promise<NodeCallOutcome<AccountsData>> {
  return call<NodeCallOutcome<AccountsData>>("account_remove", { request });
}

/* ---------------------------- 运维辅助 ---------------------------- */

export async function openNodeTerminal(request: TerminalOpenRequest): Promise<void> {
  await call<null>("open_node_terminal", { request });
}

export function listChromeProfiles(): Promise<ChromeProfileInfo[]> {
  return call<ChromeProfileInfo[]>("list_chrome_profiles");
}

export function openInChromeProfile(request: ChromeOpenRequest): Promise<ChromeOpenResult> {
  return call<ChromeOpenResult>("open_in_chrome_profile", { request });
}

/** 调用系统原生对话框选文件或目录；用户取消时返回 `null`。 */
export function pickFilesystemPath(request: PickFilesystemPathRequest): Promise<string | null> {
  return call<string | null>("pick_filesystem_path", {
    kind: request.kind,
    title: request.title ?? null,
    default_path: request.default_path ?? null,
  });
}

/* ------------------------ 桌面设置与时间线 ------------------------ */

export function getPreferences(): Promise<DesktopPreferences> {
  return call<DesktopPreferences>("get_preferences");
}

/** 自动探测本机 `acct`：只读回显路径与版本，找不到时给一句人话原因。 */
export function detectLocalAcct(): Promise<LocalAcctProbe> {
  return call<LocalAcctProbe>("detect_local_acct");
}

export function updatePreferences(preferences: DesktopPreferences): Promise<DesktopPreferences> {
  return call<DesktopPreferences>("update_preferences", { preferences });
}

export function listOperations(): Promise<OperationRecord[]> {
  return call<OperationRecord[]>("list_operations");
}

export function getMagpieAnnotations(): Promise<MagpieAnnotationsState> {
  return call<MagpieAnnotationsState>("get_magpie_annotations");
}

export function saveMagpieAnnotations(
  request: MagpieAnnotationsSaveRequest,
): Promise<MagpieAnnotationsState> {
  return call<MagpieAnnotationsState>("save_magpie_annotations", { request });
}
