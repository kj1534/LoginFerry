import type { AccountProvider, AccountScope } from "./types";
import type { SwitchScope, StateBackend, ServiceAction, MagpieAnnotation } from "./quotaTypes";

export interface ChromeProfileInfo {
  directory_name: string;
  display_name: string;
  email: string | null;
}

export interface ChromeOpenRequest {
  email: string;
  /**
   * 可选目标链接；省略时打开 Antigravity 控制台。
   * 后端只接受白名单域名下的 `https` 链接，且拒绝带凭据参数的地址。
   */
  url?: string;
}

export interface ChromeOpenResult {
  ok: boolean;
  message: string;
  profile: ChromeProfileInfo | null;
  error_code: string | null;
}

/* ------------------------------------------------------------------ */
/* 桌面端自有类型                                                       */
/* ------------------------------------------------------------------ */

export interface DesktopPreferences {
  local_acct_bin: string | null;
  magpie_annotations_path: string | null;
  default_quota_timeout_secs: number;
  offline_codex_fallback: boolean;
  /** 账号邮箱 → Chrome profile 目录名（如 `Profile 1`）。 */
  chrome_profile_overrides: Record<string, string>;
  release_repo?: string | null;
  auto_save_logins?: boolean;
  auto_quota?: boolean;
  quota_interval_mins?: number;
  close_to_tray?: boolean;
  check_updates?: boolean;
}

export interface OperationRecord {
  id: string;
  at: string;
  action: string;
  node_id: string | null;
  node_name: string | null;
  dry_run: boolean;
  ok: boolean;
  summary: string;
  detail: string | null;
}

/** 本机 `acct` 自动探测结果；只反映自动找到的默认 `acct`，不含偏好里手工指定的路径。 */
export interface LocalAcctProbe {
  found: boolean;
  path: string | null;
  version: string | null;
  error: string | null;
}

export interface MagpieAnnotationsState {
  path: string;
  exists: boolean;
  text: string;
  annotations: MagpieAnnotation[];
  error: string | null;
}

export interface MagpieAnnotationsSaveRequest {
  expected_path?: string;
  text: string;
}

export interface SwitchCodexRequest {
  node_id: string;
  alias: string;
  scope: SwitchScope | null;
  source_owner: string | null;
  state_backend: StateBackend | null;
  dry_run: boolean;
  expected_endpoint?: string | null;
}

export interface SwitchAgyRequest {
  node_id: string;
  alias: string;
  force_stop_external: boolean;
  dry_run: boolean;
  expected_endpoint?: string | null;
}

export interface WarmupRequest {
  node_id: string;
  /** 指定预热的无头槽；`all` 为真时必须留空。 */
  aliases: string[];
  /** 预热该节点的全部无头槽。 */
  all: boolean;
}

export interface ServiceAgyRequest {
  node_id: string;
  action: ServiceAction;
  lines: number | null;
}

export interface ServiceCodexRequest {
  node_id: string;
  action: ServiceAction;
  state_backend?: StateBackend | null;
  expected_endpoint?: SwitchCodexRequest["expected_endpoint"];
}

export interface AccountSaveRequest {
  node_id: string;
  provider: AccountProvider;
  alias: string;
  scope: AccountScope | null;
}

export interface AccountImportRequest {
  node_id: string;
  provider: AccountProvider;
  path: string;
  alias: string | null;
}

export interface AccountVerifyRequest {
  node_id: string;
  provider: AccountProvider;
  alias: string;
  /** 同名桌面槽位与无头槽位并存时显式选择一侧；省略或 `null` 时由后端按别名推断。 */
  scope?: AccountScope | null;
}

export interface AccountRenameRequest {
  node_id: string;
  provider: AccountProvider;
  old_alias: string;
  new_alias: string;
  /** 同名桌面槽位与无头槽位并存时显式选择一侧；省略或 `null` 时由后端按别名推断。 */
  scope?: AccountScope | null;
}

export interface AccountRemoveRequest {
  node_id: string;
  provider: AccountProvider;
  alias: string;
  /** 同名桌面槽位与无头槽位并存时显式选择一侧；省略或 `null` 时由后端按别名推断。 */
  scope?: AccountScope | null;
}

/** 带 `provider` 与 `alias` 时打开登录终端，否则打开普通交互式 shell。 */
export interface TerminalOpenRequest {
  node_id: string;
  provider: AccountProvider | null;
  alias: string | null;
  scope: AccountScope | null;
}

/** 原生路径选择器的目标类型；与 Rust 侧 `PickPathKind` 的 snake_case 序列化一致。 */
export type PickPathKind = "file" | "directory";

export interface PickFilesystemPathRequest {
  kind: PickPathKind;
  /** 对话框标题；空白会被忽略。 */
  title?: string | null;
  /** 起始位置；指向文件时退回其父目录，不存在时退回最近一层存在的父目录。 */
  default_path?: string | null;
}
