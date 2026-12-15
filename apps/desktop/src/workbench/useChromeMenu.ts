import { refreshProfiles, useProfiles } from "../state/preferences";
import { errorMessage } from "../copy/errorCopy";
import { openInChromeProfile, pickFilesystemPath } from "../lib/api";
import { findChromeProfile } from "../lib/chromeProfiles";
import type { AccountEntry, ChromeProfileInfo, DesktopPreferences } from "../lib/types";
import type { MenuEntry } from "../ui";
import { chromeProfileItems } from "./ChromeProfileMenu";

export function useChromeMenu(account: AccountEntry, preferences: DesktopPreferences,
  onUpdatePreferences: (prefs: DesktopPreferences) => Promise<void>,
  setNote: (text: string, tone: "ok" | "warn") => void) {
  const { status, profiles: chromeProfiles } = useProfiles();
  const email = account.email?.trim().toLowerCase() ?? null;
  const bound =
    email === null || email === "" ? null : (preferences.chrome_profile_overrides[email] ?? null);

  const openProfile = async (target: string, profile: ChromeProfileInfo) => {
    try {
      if (bound !== profile.directory_name) {
        await onUpdatePreferences({
          ...preferences,
          chrome_profile_overrides: { ...preferences.chrome_profile_overrides, [target]: profile.directory_name },
        });
      }
      const result = await openInChromeProfile({ email: target });
      setNote(
        result.ok ? result.message || `已在 ${profile.display_name} 打开` : result.message || "没能打开 Chrome",
        result.ok ? "ok" : "warn",
      );
    } catch (failure) {
      setNote(errorMessage(failure) || "没能打开 Chrome", "warn");
    }
  };

  const pickDirectory = async (target: string) => {
    try {
      const path = await pickFilesystemPath({ kind: "directory", title: "选择 Chrome 配置目录" });
      if (path === null) {
        return;
      }
      const profile = findChromeProfile(path, await refreshProfiles());
      if (profile === undefined) {
        setNote("所选目录名不在本机的 Chrome 个人资料列表中", "warn");
        return;
      }
      await onUpdatePreferences({
        ...preferences,
        chrome_profile_overrides: { ...preferences.chrome_profile_overrides, [target]: profile.directory_name },
      });
      setNote(`已绑定 ${profile.directory_name}`, "ok");
    } catch (failure) {
      setNote(errorMessage(failure) || "没能保存配置目录", "warn");
    }
  };

  const clearBinding = async (target: string) => {
    const overrides = { ...preferences.chrome_profile_overrides };
    delete overrides[target];
    try {
      await onUpdatePreferences({ ...preferences, chrome_profile_overrides: overrides });
      setNote("已解除绑定", "ok");
    } catch (failure) {
      setNote(errorMessage(failure) || "没能解除绑定", "warn");
    }
  };

  const extraItems: MenuEntry[] = [
    {
      kind: "group",
      key: "chrome",
      label: "在 Chrome 中打开",
      items: status === "loading" || status === "idle"
        ? [{ key: "loading", label: "正在读取个人资料…", disabledReason: "读取完成后可选择", onSelect: () => undefined }]
        : status === "error" ? [{ key: "retry", label: "读取失败，重新读取 Chrome 个人资料", onSelect: () => void refreshProfiles().catch(() => undefined) }] : chromeProfileItems({
        email,
        bound,
        profiles: chromeProfiles,
        onOpen: (profile) => void openProfile(email ?? "", profile),
        onPick: () => void pickDirectory(email ?? ""),
        onClear: () => void clearBinding(email ?? ""),
      }),
    },
  ];

  return { email, extraItems };
}
