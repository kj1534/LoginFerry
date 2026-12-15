import type { ChromeOpenRequest, ChromeOpenResult, ChromeProfileInfo, DesktopPreferences, MagpieAnnotationsState } from "../types";
import { parseAnnotations } from "./annotations";
import { DEMO_ACCOUNT_EMAIL, DEMO_PICKED_DIRECTORY, DEMO_PICKED_FILE } from "./fixtures";
import { annotationsState, okOutcome, requireObject, requireString } from "./runtime";
import { state } from "./seed";

/** 下一次路径选择是否模拟「用户点了取消」；仅供验收取消分支使用。 */
let pickCancelled = false;
const backups: { name: string; provider: string; created_at: string; accounts: number; restored: number; skipped: number }[] = [];
const retry = new Map<string, { enabled: boolean; timeout_secs: number }>();

/** 模拟用户在原生对话框里取消：一次生效，用完自动复位。 */
export function setDemoPickCancelled(cancelled: boolean): void {
  pickCancelled = cancelled;
}

export function handleDesktop(command: string, args: Record<string, unknown>): unknown {
  switch (command) {
    case "backup_list":
      return okOutcome({ directory: "C:/Users/demo/AppData/Local/AccountSwitcher/backups",
        files: backups.map(b => ({ name: b.name, modified_at: b.created_at, bytes: 3072 })) });
    case "backup_action": {
      const r = requireObject<{ action: string; name: string; provider: string; checked?: { name: string } }>(args, "request");
      if (r.action === "create") {
        const item = { name: r.provider + "-" + Date.now() + ".acctbak", provider: r.provider,
          created_at: new Date().toISOString(), accounts: 2, skipped: 0, restored: 0 };
        backups.unshift(item);
        return okOutcome(item);
      }
      const item = backups.find(b => b.name === (r.checked?.name ?? r.name));
      if (!item) throw Error("未找到演示文件。");
      return okOutcome(r.action === "check" ? item : { ...item, skipped: 1, restored: 1 });
    }
    case "desktop_resume_plan":
      return okOutcome({ target_alias: args.target, candidates: [{
        thread_id: "demo-thread", turn_id: "demo-turn", confirmation: "demo", reason: "interrupted",
        cwd: "D:/Projects/Example", interrupted_at: new Date(Date.now() - 500_000).toISOString(),
      }], skipped: [{ thread_id: "restricted-thread", reason: "account_scoped" }] });
    case "desktop_resume":
      return okOutcome({ thread_id: "demo-thread", turn_id: "demo-turn", confirmed: true });
    case "desktop_info":
      return { version: "预览", tray: false, updater: false };
    case "account_save_if_new":
      return okOutcome({ saved: false, alias: null });
    case "agy_retry_settings": {
      const device = requireObject<{ id: string }>(args, "expected_node");
      if (args.settings) retry.set(device.id, requireObject(args, "settings"));
      return okOutcome(retry.get(device.id) ?? { enabled: false, timeout_secs: 180 });
    }
    case "pick_filesystem_path": {
      // 真实环境弹系统对话框，演示环境直接给出典型路径（也可以模拟取消）。
      const kind = requireString(args, "kind");
      if (kind !== "file" && kind !== "directory") {
        throw new Error("未知的路径类型");
      }
      if (pickCancelled) {
        pickCancelled = false;
        return null;
      }
      return kind === "file" ? DEMO_PICKED_FILE : DEMO_PICKED_DIRECTORY;
    }

    case "list_chrome_profiles":
      return [
        { directory_name: "Default", display_name: "个人", email: "personal@example.com" },
        { directory_name: "Profile 1", display_name: "工作", email: DEMO_ACCOUNT_EMAIL },
      ] satisfies ChromeProfileInfo[];

    case "open_in_chrome_profile": {
      const request = requireObject<ChromeOpenRequest>(args, "request");
      const profiles = [
        { directory_name: "Default", display_name: "个人", email: "personal@example.com" },
        { directory_name: "Profile 1", display_name: "工作", email: DEMO_ACCOUNT_EMAIL },
      ] satisfies ChromeProfileInfo[];
      const override = Object.entries(state.preferences.chrome_profile_overrides).find(
        ([email]) => email.trim().toLowerCase() === request.email.trim().toLowerCase(),
      );
      const profile = override
        ? profiles.find((item) => item.directory_name === override[1])
        : profiles.find(
            (item) => item.email?.toLowerCase() === request.email.trim().toLowerCase(),
          );
      return {
        ok: profile !== undefined,
        message: profile ? "已在对应 Chrome 账号中打开链接。" : "没有匹配的 Chrome 账号。",
        profile: profile ?? null,
        error_code: profile ? null : "profile_not_found",
      } satisfies ChromeOpenResult;
    }

    case "detect_local_acct":
      // 真实环境只自动找默认安装；演示环境直接给一个典型路径。
      return { found: true, path: DEMO_PICKED_FILE, version: "acct 0.2.0", error: null };

    case "get_preferences":
      return { ...state.preferences };

    case "update_preferences":
      state.preferences = requireObject<DesktopPreferences>(args, "preferences");
      return { ...state.preferences };

    case "list_operations":
      return [...state.operations];

    case "get_magpie_annotations":
      return annotationsState();

    case "save_magpie_annotations": {
      const request = requireObject<{ text: string; expected_path?: string }>(args, "request");
      const path = annotationsState().path;
      if (request.expected_path != null && request.expected_path !== path) throw new Error("标注文件路径已更改，请重新读取后再保存。");
      const parsed = parseAnnotations(request.text);
      if (parsed.error !== null) {
        // 真实 IPC 会以错误拒绝这次保存，演示适配器保持同样的行为。
        throw new Error(parsed.error);
      }
      state.annotationsByPath.set(path, request.text);
      return {
        ...annotationsState(),
        text: request.text,
        annotations: parsed.annotations,
        error: null,
      } satisfies MagpieAnnotationsState;
    }
  }
}
