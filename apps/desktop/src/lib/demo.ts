import { handleAccounts } from "./demo/accounts";
import { handleDesktop } from "./demo/desktop";
import { handleFleet } from "./demo/fleet";
import { handleNodes } from "./demo/nodes";
import { handleServices } from "./demo/services";
import { handleSwitches } from "./demo/switches";

// 浏览器独立预览用的内存适配器：无 Tauri 宿主时提供 4 端典型数据与状态变更，
// 让页面在 `vite dev` / `vite preview` 中也能真实渲染与交互。
//
// 这里只模拟桌面壳的编排结果，不复制 `acct` 的业务规则：切号只改演示快照里的活跃别名，
// 不涉及任何凭据、进程或文件。

export { setDemoPickCancelled } from "./demo/desktop";

function handle(command: string, args: Record<string, unknown>): unknown {
  switch (command) {
    case "list_nodes":
    case "upsert_node":
    case "delete_node":
    case "discover_nodes":
    case "probe_managed_node":
    case "probe_nodes":
    case "import_discovered_nodes":
    case "install_source":
    case "install_remote_acct":
      return handleNodes(command, args);
    case "fleet_refresh":
    case "refresh_node":
    case "query_doctor":
    case "query_quota":
    case "refresh_node_state":
    case "warmup_codex":
    case "schedule_warmup_status":
    case "schedule_warmup_enable":
    case "schedule_warmup_disable":
    case "jobs_list":
    case "jobs_resume":
    case "wakeup_plan":
      return handleFleet(command, args);
    case "switch_codex":
    case "switch_agy":
    case "recover_node":
      return handleSwitches(command, args);
    case "service_agy":
    case "service_codex":
      return handleServices(command, args);
    case "account_save":
    case "account_login":
    case "list_node_accounts":
    case "account_import":
    case "account_verify":
    case "account_rename":
    case "account_remove":
    case "open_node_terminal":
      return handleAccounts(command, args);
    case "pick_filesystem_path":
    case "list_chrome_profiles":
    case "open_in_chrome_profile":
    case "detect_local_acct":
    case "backup_list":
    case "backup_action":
    case "desktop_resume_plan":
    case "desktop_resume":
    case "desktop_info":
    case "account_save_if_new":
    case "agy_retry_settings":
    case "get_preferences":
    case "update_preferences":
    case "list_operations":
    case "get_magpie_annotations":
    case "save_magpie_annotations":
      return handleDesktop(command, args);
    default:
      throw new Error(`浏览器预览模式不支持命令：${command}`);
  }
}

/** 内存适配器入口；签名与 `@tauri-apps/api/core` 的 `invoke` 对齐。 */
export async function demoInvoke<T>(
  command: string,
  args: Record<string, unknown> = {},
): Promise<T> {
  const value = handle(command, structuredClone(args));
  return structuredClone(value) as T;
}
