// 9 项体检的人话映射（对照 docs/desktop-ui-design.md 第 4.2 节）。
//
// 三项固定输出：通过时显示什么、失败时标题是什么、下一步该做什么。
// `skipped` 一律显示「未检查（未启用）」，不算失败、不用告警色。

import { PROVIDER_NAME } from "./glossary";
import type { CheckStatus, DoctorCheck, DoctorCheckKind, PendingTransaction } from "../lib/types";

export interface HealthCopy {
  label: string;
  passTitle: string;
  failTitle: string;
  nextStep: string;
}

export const SKIPPED_TITLE = "未检查（未启用）";

export const HEALTH_COPY: Record<DoctorCheckKind, HealthCopy> = {
  codex_binary: {
    label: "Codex 程序",
    passTitle: "Codex 程序可用",
    failTitle: "这台设备上找不到 Codex",
    nextStep: "确认已安装 Codex，并检查终端能否找到它",
  },
  codex_version: {
    label: "Codex 版本",
    passTitle: "Codex 版本兼容",
    failTitle: "Codex 版本偏旧",
    nextStep: "在终端升级 Codex 后重试",
  },
  agy_binary: {
    label: "AGY 程序",
    passTitle: "AGY 程序可用",
    failTitle: "这台设备上找不到 AGY",
    nextStep: "安装 AGY 客户端或检查路径",
  },
  agy_version: {
    label: "AGY 版本",
    passTitle: "AGY 版本兼容",
    failTitle: "AGY 版本与管理工具不兼容",
    nextStep: "升级 AGY，或在运维栏里升级服务后重试",
  },
  headless_codex_config: {
    label: "隔离运行槽配置",
    passTitle: "隔离运行槽配置正常",
    failTitle: "隔离运行槽配置不完整",
    nextStep: "在终端重新登录对应隔离运行槽",
  },
  desktop_sqlite_schema: {
    label: "桌面端状态数据库",
    passTitle: "桌面端状态数据库正常",
    failTitle: "桌面端状态数据库结构不兼容",
    nextStep: "备份后在终端升级桌面端数据",
  },
  pi_magpie_config: {
    label: "Magpie 网关配置",
    passTitle: "Magpie 网关配置正常",
    failTitle: "Magpie 网关配置读取异常",
    nextStep: "到「设备与设置」核对配置与标注路径",
  },
  legacy_conflicts: {
    label: "旧版配置冲突",
    passTitle: "无旧版配置冲突",
    failTitle: "检测到旧版残留配置冲突",
    nextStep: "在终端清理旧版配置后再切换账号",
  },
  pending_transactions: {
    label: "未完成的切换",
    passTitle: "无未完成的切换",
    failTitle: "上次账号切换没有完成",
    nextStep: "点击「一键恢复」还原状态",
  },
};

/** 体检项标题：`skipped` 优先，其后按通过/失败取文案。 */
export function checkTitle(check: DoctorCheck): string {
  if (check.status === "skipped") {
    return SKIPPED_TITLE;
  }
  const copy = HEALTH_COPY[check.check];
  return check.status === "pass" ? copy.passTitle : copy.failTitle;
}

/** 只有失败项才给下一步动作；通过与未检查都没有可执行动作。 */
export function checkNextStep(check: DoctorCheck): string | null {
  return check.status === "fail" ? HEALTH_COPY[check.check].nextStep : null;
}

/** 失败项才计入异常，`skipped` 既不算通过也不算失败。 */
export function isCheckFailure(check: DoctorCheck): boolean {
  return check.status === "fail";
}

/** 体检结果的整体语气，供状态图形与配色使用。 */
export function checkTone(status: CheckStatus): "ok" | "warn" | "neutral" {
  if (status === "pass") {
    return "ok";
  }
  return status === "fail" ? "warn" : "neutral";
}

/** 一条未完成事务的人话描述。 */
export function describePendingTransaction(transaction: PendingTransaction): string {
  return `${PROVIDER_NAME[transaction.provider]} 上次切换没有完成，点「一键恢复」就能还原`;
}
