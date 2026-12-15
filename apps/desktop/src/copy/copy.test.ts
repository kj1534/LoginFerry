import { describe, expect, it } from "vitest";

import { NodeBusyError } from "../state/useNodeLock";
import { mapInstallError, mapOutcomeError, mapRuntimeError } from "./errorCopy";
import {
  AGY_MANUAL_NOTE, aliasError, loginAliasError, CACHE_SOURCE_COPY, CODEX_SCOPE_COMPACT, CODEX_SCOPE_LABEL,
  CODEX_SCOPE_SHORT, endpointLabel, ISOLATION_FOOTNOTE, PROVIDER_NAME, ROLLBACK_NOTE,
  STATE_BACKEND_LABEL, SWITCH_SCOPE_LABEL, targetKindLabel,
} from "./glossary";
import {
  checkNextStep, checkTitle, checkTone, describePendingTransaction, HEALTH_COPY, SKIPPED_TITLE,
} from "./healthCopy";
import { describeOperation, describeOperationSummary, operationResultLabel } from "./opLogCopy";
import type { DoctorCheck, DoctorCheckKind } from "../lib/types";

/** 设计文档第 4 章明令禁止出现在用户可见文案里的术语。 */
const FORBIDDEN = ["实时 RPC", "Rollout 缓存", "agy usage", "无头槽", "来源 owner", "CODEX_HOME", "门禁", "预演"];
const CHECKS: DoctorCheckKind[] = ["codex_binary", "codex_version", "agy_binary", "agy_version",
  "headless_codex_config", "desktop_sqlite_schema", "pi_magpie_config", "legacy_conflicts", "pending_transactions"];
const ACTIONS: [string, string][] = [
  ["switch_codex", "切换账号"], ["switch_agy", "切换账号"], ["warmup_codex", "预热账号"],
  ["schedule_warmup_enable", "开启定时预热"], ["schedule_warmup_disable", "停用定时预热"],
  ["recover_node", "恢复账号文件"], ["account_save", "保存账号"], ["account_import", "导入账号"],
  ["account_verify", "验证账号"], ["account_rename", "重命名账号"], ["account_remove", "移除账号"],
  ["upsert_node", "更新设备配置"], ["delete_node", "移除设备"], ["service_agy", "AGY 服务操作"],
  ["service_codex", "Codex 服务操作"], ["install_acct", "安装 acct"],
  ["save_magpie_annotations", "更新 Magpie 模型标注"], ["probe_nodes", "扫描并探测设备"],
  ["import_discovered_nodes", "纳管设备"]];

function expectPlainLanguage(texts: readonly string[]): void {
  for (const text of texts) {
    for (const term of FORBIDDEN) {
      expect(text, `「${text}」不得包含禁用术语「${term}」`).not.toContain(term);
    }
  }
}

function doctorCheck(check: DoctorCheckKind, status: DoctorCheck["status"]): DoctorCheck {
  return { check, status, message: "raw backend message", details: null };
}

describe("glossary", () => {
  it("uses one wording per concept and keeps the disclaimers verbatim", () => {
    expect(PROVIDER_NAME).toEqual({ codex: "Codex", agy: "AGY" });
    expect(CODEX_SCOPE_LABEL).toEqual({ desktop: "桌面与命令行共用（~/.codex）", headless: "隔离运行槽（~/.codex-accounts/<别名>）" });
    expect(CODEX_SCOPE_SHORT).toEqual({ desktop: "共用", headless: "隔离槽" });
    expect(CODEX_SCOPE_COMPACT).toEqual({ desktop: "共用", headless: "隔离槽" });
    expect(SWITCH_SCOPE_LABEL).toEqual({ desktop: "桌面与命令行共用的登录", "headless-default": "隔离运行槽的默认账号" });
    expect(STATE_BACKEND_LABEL).toEqual({ sqlite: "数据库", json: "JSON 文件" });
    expect(CACHE_SOURCE_COPY).toEqual({
      live_http: "实时额度", live_rpc: "实时额度", rollout_cache: "来自最近会话记录",
      agy_usage_cli: "AGY 额度", project_billing: "GCP 项目计费", annotated: "本地标注",
    });
    expect(ROLLBACK_NOTE).toBe("出问题时可以一键恢复（不会自动回滚）");
    expect(ISOLATION_FOOTNOTE).toBe("各设备的账号互相独立，在这里切换不会影响其他设备。");
    expect(AGY_MANUAL_NOTE).toBe("AGY 不会自动切号，这一步由你确认");
  });
  it("labels targets and endpoints without credentials", () => {
    expect(targetKindLabel({ kind: "local" })).toBe("本机");
    expect(targetKindLabel({ kind: "wsl", distribution: "Ubuntu" })).toBe("WSL");
    expect(targetKindLabel({ kind: "ssh", host: "office" })).toBe("SSH");
    expect(endpointLabel({ kind: "local" })).toBe("本机");
    expect(endpointLabel({ kind: "ssh", host: "office", user: "example" })).toBe("example@office");
    expect(endpointLabel({ kind: "wsl", distribution: "Ubuntu" })).toBe("wsl://Ubuntu");
  });

  it("validates aliases on blur with plain sentences", () => {
    expect(aliasError("primary")).toBeNull();
    expect(aliasError("工作账号-1")).toBeNull();
    expect(aliasError("   ")).toBe("请填写账号别名");
    expect(aliasError("a".repeat(41))).toBe("别名最多 40 个字符");
    expect(aliasError("../escape")).toContain("别名只能用");
    expect(aliasError("-dash")).toContain("别名只能用");
  });
});

describe("healthCopy", () => {
  it("covers all nine checks with pass, fail, skipped and next step copy", () => {
    for (const check of CHECKS) {
      const copy = HEALTH_COPY[check];
      expect(copy.passTitle).not.toBe(copy.failTitle);
      expect(checkTitle(doctorCheck(check, "pass"))).toBe(copy.passTitle);
      expect(checkTitle(doctorCheck(check, "fail"))).toBe(copy.failTitle);
      expect(checkNextStep(doctorCheck(check, "fail"))).toBe(copy.nextStep);
      expect(checkNextStep(doctorCheck(check, "pass"))).toBeNull();
      expect(checkTitle(doctorCheck(check, "skipped"))).toBe(SKIPPED_TITLE);
      expect(checkNextStep(doctorCheck(check, "skipped"))).toBeNull();
      expect(checkTone(doctorCheck(check, "skipped").status)).toBe("neutral");
    }
    expect(SKIPPED_TITLE).toBe("未检查（未启用）");
  });

  it("describes a pending transaction without the raw stage", () => {
    const text = describePendingTransaction({ provider: "agy", id: "agy-1", stage: "writing" });
    expect(text).toContain("AGY");
    expect(text).toContain("一键恢复");
    expect(text).not.toContain("writing");
  });
});

describe("mapOutcomeError", () => {
  it("puts unreachable devices first and recognises a changed endpoint", () => {
    expect(mapOutcomeError({ error: "timeout", exit_code: null }, { reachable: false })).toMatchObject({
      title: "连不上这台设备", recoveryKind: "retry", detail: "timeout",
    });
    const moved = mapOutcomeError({ error: "节点连接目标已变更，请重新预检后再执行切号。", exit_code: 3 });
    expect(moved).toMatchObject({ title: "这台设备的连接地址刚刚变了", recoveryKind: "retry" });
  });

  it("maps exit codes 2, 4 and 5", () => {
    expect(mapOutcomeError({ error: "bad args", exit_code: 2 })).toMatchObject({
      title: "参数或配置有误", recoveryKind: "edit_node",
    });
    expect(mapOutcomeError({ error: "expired", exit_code: 4 })).toMatchObject({
      title: "账号登录状态已失效", recoveryKind: "relogin",
    });
    expect(mapOutcomeError({ error: "partial", exit_code: 5 })).toMatchObject({
      title: "部分数据没拿到，已显示能确认的部分", recoveryKind: "retry",
    });
  });

  it("splits exit code 3, reports a busy device and falls back for unknown failures", () => {
    expect(mapOutcomeError({ error: "RECOVERY_REQUIRED: 存在未恢复事务", exit_code: 3 })).toMatchObject({
      title: "当前环境存在冲突，暂时不能切换", recoveryKind: "recover",
    });
    expect(mapOutcomeError({ error: "PREFLIGHT_BLOCKED: 外部 AGY 进程正在运行", exit_code: 3 }))
      .toMatchObject({ title: "当前环境存在冲突，暂时不能切换", recoveryKind: "force_stop_external" });
    expect(mapOutcomeError({ error: "文件被占用", exit_code: 3 }).recoveryKind).toBe("retry");
    expect(mapOutcomeError({ error: "LOCK_BUSY", exit_code: null })).toMatchObject({
      title: "这台设备正在执行其他操作", recoveryKind: "retry",
    });
    expect(mapOutcomeError({ error: null, exit_code: null })).toMatchObject({
      title: "操作没有完成", detail: "没有更多信息", recoveryKind: "retry",
    });
  });
});

describe("mapRuntimeError", () => {
  it("shows the operation holding the lock in runtime error guidance", () => {
    const error = new NodeBusyError("demo-node", "保存账号");
    expect(mapRuntimeError(error)).toMatchObject({
      title: "这台设备正在执行其他操作",
      nextAction: "这台设备正在保存账号，完成后再试。",
      recoveryKind: "retry",
    });
  });

  it("keeps the thrown message as detail and honours a fallback title", () => {
    expect(mapRuntimeError(new Error("IPC 连接断开"), "读取设置失败")).toMatchObject({
      title: "读取设置失败", detail: "IPC 连接断开", recoveryKind: "retry",
    });
    expect(mapRuntimeError("boom").detail).toBe("boom");
    expect(mapRuntimeError({ message: "对象里的消息" }).detail).toBe("对象里的消息");
    expect(mapRuntimeError(undefined)).toMatchObject({
      title: "操作没有完成", detail: "没有更多信息",
    });
  });
});

describe("opLogCopy", () => {
  it("maps every known action to a human title and tags dry runs", () => {
    for (const [action, title] of ACTIONS) {
      const copy = describeOperation({ action, dry_run: false, summary: "" });
      expect(copy.title).toBe(title);
      expect(copy.tag).toBeNull();
    }
    const dryRun = describeOperation({
      action: "switch_codex", dry_run: true, summary: "切换 codex 到 primary（headless-default）（预演）",
    });
    expect(dryRun.tag).toBe("仅检查");
    expect(dryRun.summary).toBe("切换 Codex 到 primary（隔离运行槽的默认账号）");
  });
  it("folds unknown actions into a neutral title and labels results", () => {
    expect(describeOperation({ action: "future_action", dry_run: false, summary: "x" }).title)
      .toBe("其他操作");
    expect(describeOperationSummary("  恢复 codex 事务  ")).toBe("恢复 Codex 事务");
    expect(operationResultLabel(true)).toBe("成功");
    expect(operationResultLabel(false)).toBe("失败");
  });
});
describe("plain language", () => {
  it("keeps every user facing string free of backend jargon", () => {
    const health = CHECKS.flatMap((check) => [
      HEALTH_COPY[check].passTitle, HEALTH_COPY[check].failTitle, HEALTH_COPY[check].nextStep,
    ]);
    const errors = [
      mapOutcomeError({ error: "x", exit_code: null }, { reachable: false }),
      mapOutcomeError({ error: "节点连接目标已变更", exit_code: null }),
      mapOutcomeError({ error: "x", exit_code: 2 }),
      mapOutcomeError({ error: "RECOVERY_REQUIRED", exit_code: 3 }),
      mapOutcomeError({ error: "外部 AGY 进程", exit_code: 3 }),
      mapOutcomeError({ error: "x", exit_code: 4 }),
      mapOutcomeError({ error: "x", exit_code: 5 }),
      mapOutcomeError({ error: "LOCK_BUSY", exit_code: null }),
      mapOutcomeError({ error: null, exit_code: null }),
      mapRuntimeError(new Error("COMMAND_FAILED"), "读取设置失败"),
    ];
    expectPlainLanguage([
      ...Object.values(PROVIDER_NAME), ...Object.values(CODEX_SCOPE_LABEL),
      ...Object.values(CODEX_SCOPE_SHORT), ...Object.values(CODEX_SCOPE_COMPACT),
      ...Object.values(SWITCH_SCOPE_LABEL), ...Object.values(STATE_BACKEND_LABEL),
      ...Object.values(CACHE_SOURCE_COPY), ...health, SKIPPED_TITLE,
      ROLLBACK_NOTE, ISOLATION_FOOTNOTE, AGY_MANUAL_NOTE, aliasError("..") ?? "",
      describePendingTransaction({ provider: "codex", id: "t", stage: "apply" }),
      ...errors.flatMap((error) => [error.title, error.nextAction]),
    ]);
    for (const error of errors) {
      expect(error.title, "原始 error.code 不得当标题").not.toMatch(/^[A-Z][A-Z0-9_]{3,}$/);
    }
  });
});

it("validates aliases by login scope and Windows directory rules", () => {
  expect(loginAliasError("", null)).toBe("请填写账号别名");
  expect(loginAliasError("测试@demo", "desktop")).toBeNull();
  expect(loginAliasError("测试@demo", "headless")).not.toBeNull();
  expect(loginAliasError("DEFAULT", "headless")).not.toBeNull();
  expect(loginAliasError("COM1.demo", "headless", "windows")).not.toBeNull();
  expect(loginAliasError("COM1.demo", "headless", "linux")).toBeNull();
});

it("keeps the install summary and all supplied technical fields", () => {
  expect(mapInstallError({
    code: "release_asset_unavailable", message: "没有对应架构的发布包",
    technical_details: { message: "asset unavailable", http_status: 404, exit_code: 0, stdout: "synthetic stdout", stderr: "synthetic stderr" },
  })).toMatchObject({
    title: "没有对应架构的发布包", nextAction: expect.stringContaining("发布仓库"),
    detail: "asset unavailable\nHTTP 404\n退出码 0\nstdout\nsynthetic stdout\nstderr\nsynthetic stderr",
  });
});

it("translates a desktop startup timeout", () => {
  expect(mapOutcomeError({ error: "Codex desktop did not start before the readiness check timed out", exit_code: 1 }).title)
    .toBe("Codex 桌面端没有在 8 秒内启动");
});

it("gives Codex-specific repair advice without suggesting an unrelated acct path", () => {
  expect(HEALTH_COPY.codex_binary.nextStep).toContain("Codex");
  expect(HEALTH_COPY.codex_binary.nextStep).not.toContain("acct");
});
