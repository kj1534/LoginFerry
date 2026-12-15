// 操作记录的人话映射（对照 docs/desktop-ui-design.md 第 4.4 节）。
//
// 时间线里能出现的三类信息：动作人话名、`dry_run` 的「仅检查」标签、
// 以及去掉后端术语后的摘要。原始 `action` 只用于查表，不直接展示。

import type { OperationRecord } from "../lib/types";

export interface OperationCopy {
  title: string;
  tag: string | null;
  summary: string;
}

const ACTION_TITLE: Record<string, string> = {
  switch_codex: "切换账号",
  switch_agy: "切换账号",
  warmup_codex: "预热账号",
  schedule_warmup_enable: "开启定时预热",
  schedule_warmup_disable: "停用定时预热",
  recover_node: "恢复账号文件",
  account_save: "保存账号",
  account_login: "登录账号",
  account_import: "导入账号",
  account_verify: "验证账号",
  account_rename: "重命名账号",
  account_remove: "移除账号",
  upsert_node: "更新设备配置",
  delete_node: "移除设备",
  save_magpie_annotations: "更新 Magpie 模型标注",
  probe_nodes: "扫描并探测设备",
  import_discovered_nodes: "纳管设备",
  install_acct: "安装 acct",
  service_agy: "AGY 服务操作",
  service_codex: "Codex 服务操作",
};

/** 摘要里的后端写法换成界面说法；顺序敏感，长匹配先跑。 */
const SUMMARY_RULES: ReadonlyArray<readonly [RegExp, string]> = [
  [/（headless-default）/g, "（隔离运行槽的默认账号）"],
  [/（desktop）/g, "（共用）"],
  [/（预演）/g, ""],
  [/\bcodex\b/g, "Codex"],
  [/\bagy\b/g, "AGY"],
];

/** 摘要去术语：保留账号别名与数量，只把作用域与供应商名换成界面说法。 */
export function describeOperationSummary(summary: string): string {
  return SUMMARY_RULES.reduce(
    (text, [pattern, replacement]) => text.replace(pattern, replacement),
    summary.trim(),
  );
}

/** 未知动作统一收口成中性文案，绝不把后端 action 标识抛到界面上。 */
const UNKNOWN_ACTION = "其他操作";

/** 一条操作记录的界面文案。 */
export function describeOperation(
  record: Pick<OperationRecord, "action" | "dry_run" | "summary">,
): OperationCopy {
  return {
    title: ACTION_TITLE[record.action] ?? UNKNOWN_ACTION,
    tag: record.dry_run ? "仅检查" : null,
    summary: describeOperationSummary(record.summary),
  };
}

/** 结果列的人话标签，与操作记录表保持一致。 */
export function operationResultLabel(ok: boolean): string {
  return ok ? "成功" : "失败";
}
