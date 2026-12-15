import type { AccountProvider, SwitchScope } from "../lib/types";

export const WARMUP_DESCRIPTION = "为选中的隔离运行槽发一次只读请求，激活或刷新 5 小时额度计时。每个槽约消耗 1 次模型请求。";
export const WARMUP_DESKTOP_REASON = "预热只适用于隔离运行槽。";
export const CURRENT_ACCOUNT_REASON = "这就是当前正在使用的账号。";

export function switchDescription(provider: AccountProvider, scope: SwitchScope | null, alias: string): string {
  if (provider === "agy") return `用 ${alias} 登录这台设备的 AGY 默认端。切换可能中断正在运行的 AGY 会话。`;
  if (scope === "headless-default") return `把 ${alias} 设为隔离运行槽的默认账号。桌面与命令行继续使用共用登录。`;
  return `用 ${alias} 替换 ~/.codex 里的登录，桌面与命令行共用的登录都会变更。`;
}

export const VERIFY_DESCRIPTION = {
  codex: "只读本地凭据并核对账号身份，无需联网或消耗额度。",
  agy: "在隔离目录联网刷新一次凭据并核对账号身份，可能轮换刷新令牌，无需调用模型或消耗额度。",
};
