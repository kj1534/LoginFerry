// AGY 行尾菜单里的「在 Chrome 中打开」分组：按邮箱绑定配置目录，打开时走同一条绑定。

import { CHROME_PROFILE_USAGE } from "../lib/chromeProfiles";
import type { ChromeProfileInfo } from "../lib/types";
import type { MenuItem } from "../ui";

export interface ChromeProfileItemsArgs {
  email: string | null;
  /** 已绑定的配置目录名；`null` 表示这个账号还没绑定。 */
  bound: string | null;
  profiles: readonly ChromeProfileInfo[];
  onOpen: (profile: ChromeProfileInfo) => void;
  onPick: () => void;
  onClear: () => void;
}

export function chromeProfileItems({
  email,
  bound,
  profiles,
  onOpen,
  onPick,
  onClear,
}: ChromeProfileItemsArgs): MenuItem[] {
  if (email === null || email === "") {
    return [
      {
        key: "chrome-no-email",
        label: "这个账号没有邮箱，无法绑定 Chrome 配置",
        onSelect: () => undefined,
        disabledReason: "绑定需要账号邮箱。",
        description: CHROME_PROFILE_USAGE,
      },
    ];
  }
  const items: MenuItem[] = [];
  if (profiles.length === 0) {
    items.push({
      key: "chrome-empty",
      label: "未读到本机 Chrome 个人资料",
      onSelect: () => undefined,
      disabledReason: "仅支持 Windows。可在 Chrome 中创建个人资料后重试。",
      description: CHROME_PROFILE_USAGE,
    });
  }
  if (bound && !profiles.some(profile => profile.directory_name === bound)) {
    items.push({ key: "chrome-invalid", label: "原配置目录已失效", disabledReason: "请选择其他个人资料或解除绑定。", onSelect: () => undefined });
  }
  for (const [index, profile] of profiles.entries()) {
    items.push({
      key: `chrome:${profile.directory_name}`,
      label:
        profile.directory_name === bound
          ? `${profile.display_name} · 已绑定`
          : `绑定并打开 · ${profile.display_name}`,
      ...(index === 0 ? { description: CHROME_PROFILE_USAGE } : {}),
      onSelect: () => onOpen(profile),
    });
  }
  items.push({ key: "chrome-pick", label: "指定配置目录…", onSelect: onPick, description: "选择本机 Chrome 个人资料目录。已绑定的目录失效时，不会改用邮箱匹配。" });
  if (bound !== null) {
    items.push({ key: "chrome-clear", label: "解除绑定", onSelect: onClear });
  }
  return items;
}
