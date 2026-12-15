// 报错人话化（对照 docs/desktop-ui-design.md 第 4.3 节）。
//
// 统一结构：人话标题（发生了什么）+ 下一步动作 + 默认折叠的技术详情。
// 原始 `error.code` / `exit_code` 只进 `detail`，绝不拿来当标题。

import { formatTechnicalDetails } from "./technicalDetails";
export { formatTechnicalDetails };
import type { InstallAcctError } from "../lib/types";

/** 前端统一报错形状；`recoveryKind` 决定展示哪个主操作按钮。 */
export interface UiError {
  title: string;
  nextAction: string;
  recoveryKind?: "recover" | "force_stop_external" | "stop_codex" | "relogin" | "retry" | "edit_node";
  detail: string;
}

export interface OutcomeLike {
  error: string | null;
  exit_code: number | null;
}

export interface OutcomeContext {
  reachable?: boolean;
  codexDesktop?: boolean;
}

const NO_DETAIL = "没有更多信息";

function uiError(
  title: string,
  nextAction: string,
  detail: string,
  recoveryKind?: UiError["recoveryKind"],
): UiError {
  const result: UiError = { title, nextAction, detail: detail.trim() || NO_DETAIL };
  if (recoveryKind !== undefined) {
    result.recoveryKind = recoveryKind;
  }
  return result;
}

/** 把任意抛出值折算成一句可展示的原文，交给折叠的「技术详情」。 */
export function errorMessage(error: unknown): string {
  if (typeof error === "string") {
    return error.trim();
  }
  if (error instanceof Error) {
    return error.message.trim();
  }
  if (error !== null && typeof error === "object" && "message" in error) {
    const message = (error as { message: unknown }).message;
    return typeof message === "string" ? message.trim() : "";
  }
  return "";
}

const ENDPOINT_HINTS = ["连接目标已变更", "连接地址", "expected_endpoint", "ENDPOINT_MISMATCH"];
const RECOVERY_HINTS = ["RECOVERY", "未完成", "未恢复", "恢复"];
const EXTERNAL_HINTS = ["AGY 进程", "agy 进程", "外部进程", "force_stop_external", "EXTERNAL"];
const LOCK_HINTS = ["LOCK_BUSY", "这台设备正在", "正在执行", "设备忙", "device busy"];

function mentions(text: string, hints: readonly string[]): boolean {
  const haystack = text.toLowerCase();
  return hints.some((hint) => haystack.includes(hint.toLowerCase()));
}

/**
 * 把一次 IPC 结果折算成人话报错。
 *
 * 判定顺序按「事实强度」排：连不上 > 端点变了 > 具体退出码 > 设备忙 > 未知。
 */
export function mapOutcomeError(
  outcome: OutcomeLike,
  context?: OutcomeContext,
): UiError {
  const detail = (outcome.error ?? "").trim();

  if (context?.reachable === false) {
    return uiError(
      "连不上这台设备",
      "确认设备在线后重试连接；地址填错了就先编辑设备。",
      detail,
      "retry",
    );
  }

  if (mentions(detail, ENDPOINT_HINTS)) {
    return uiError(
      "这台设备的连接地址刚刚变了",
      "重新检查后再切换；如果地址确实改过，先编辑设备。",
      detail,
      "retry",
    );
  }

  switch (outcome.exit_code) {
    case 2:
      return uiError(
        "参数或配置有误",
        "检查设备地址、账号名称或高级存储选项后重试。",
        detail,
        "edit_node",
      );
    case 3:
      if (context?.codexDesktop && mentions(detail, ["Codex processes are still running"])) {
        return uiError(
          "Codex 桌面端仍在运行",
          "停止 Codex 后重新检查能否切换。",
          detail,
          "stop_codex",
        );
      }
      if (mentions(detail, EXTERNAL_HINTS)) {
        return uiError(
          "当前环境存在冲突，暂时不能切换",
          "勾选「强制停止外部 AGY 进程」后会自动重新检查。",
          detail,
          "force_stop_external",
        );
      }
      if (mentions(detail, RECOVERY_HINTS)) {
        return uiError(
          "当前环境存在冲突，暂时不能切换",
          "先点「一键恢复」还原上次没完成的切换，再重新检查。",
          detail,
          "recover",
        );
      }
      return uiError(
        "当前环境存在冲突，暂时不能切换",
        "先关掉占用账号文件的程序，再重新检查。",
        detail,
        "retry",
      );
    case 4:
      return uiError(
        "账号登录状态已失效",
        "请在该设备的「添加账号」中重新登录同一账号和作用域，再重试切换。",
        detail,
        "relogin",
      );
    case 5:
      return uiError(
        "部分数据没拿到，已显示能确认的部分",
        "重试没拿到的部分；其余数字可以继续看。",
        detail,
        "retry",
      );
    default:
      break;
  }

  if (mentions(detail, ["Codex desktop did not start before the readiness check timed out"])) {
    return uiError("Codex 桌面端没有在 8 秒内启动",
      "确认 Codex 桌面端能在这台设备上正常打开后再试。", detail, "retry");
  }

  if (mentions(detail, LOCK_HINTS)) {
    return uiError(
      "这台设备正在执行其他操作",
      detail.startsWith("这台设备正在") ? detail : "等当前操作完成后再试。",
      detail,
      "retry",
    );
  }

  return uiError(
    "操作没有完成",
    "重试一次；还不行就展开「技术详情」复制报错。",
    detail,
    "retry",
  );
}

/** 前端自身抛错（网络中断、适配器抛异常等）走同一套人话结构。 */
export function mapRuntimeError(err: unknown, fallbackTitle?: string): UiError {
  const detail = errorMessage(err);
  const mapped = mapOutcomeError({ error: detail === "" ? null : detail, exit_code: null });
  const title = mapped.recoveryKind === "retry" && mentions(detail, LOCK_HINTS) ? mapped.title : fallbackTitle ?? mapped.title;
  return { ...mapped, title, detail: detail === "" ? mapped.detail : detail };
}

const INSTALL_ACTION: Record<InstallAcctError["code"], string> = {
  release_asset_unavailable: "检查「桌面偏好」中的发布仓库，或手动安装 acct 后重新扫描。",
  download_failed: "检查设备能否访问发布仓库，再试一次。",
  install_command_failed: "查看技术详情，检查设备上的安装权限后再试。",
  install_failed: "查看技术详情后重试，或手动安装 acct。",
};

export function mapInstallError(error: unknown): UiError {
  if (error === null || typeof error !== "object" || !("code" in error)
    || !("technical_details" in error)) return mapRuntimeError(error, "没能装上 acct");
  const installError = error as InstallAcctError;
  return uiError(errorMessage(installError) || "没能装上 acct",
    INSTALL_ACTION[installError.code] ?? INSTALL_ACTION.install_failed,
    formatTechnicalDetails(installError.technical_details), "retry");
}
