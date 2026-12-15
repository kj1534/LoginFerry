import { chromeDirName } from "./format";
import type { ChromeProfileInfo } from "./types";

export const CHROME_PROFILE_USAGE = "仅在本机 Windows 上用「在 Chrome 中打开」访问 Antigravity 控制台或验证链接时使用。登录、切号和额度查询各自独立。";

export function findChromeProfile(directory: string, profiles: readonly ChromeProfileInfo[]): ChromeProfileInfo | undefined {
  const name = chromeDirName(directory).toLowerCase();
  return profiles.find((profile) => profile.directory_name.toLowerCase() === name);
}
