// 全站统一中文人话词汇表（对照 docs/desktop-ui-design.md 第 4.1 节）。
//
// 这里只放纯常量与纯函数：不读状态、不发请求，因此任何视图都能安全复用。
// 后端术语（`live_rpc`、`headless`、`state_backend` 等）只出现在本文件的键名里，
// 一旦要展示给用户，必须换成下面这些说法。

import { formatNodeEndpoint } from "../lib/format";
import type {
  AccountProvider,
  AccountScope,
  AgyQuotaSource,
  CodexQuotaSource,
  MagpieAnnotationSource,
  NodeTarget,
  StateBackend,
  SwitchScope,
} from "../lib/types";

/** 供应商显示名。 */
export const PROVIDER_NAME: Record<AccountProvider, string> = {
  codex: "Codex",
  agy: "AGY",
};

/** Codex 作用域：完整说法，用于分区标题与分段控件。 */
export const CODEX_SCOPE_LABEL: Record<AccountScope, string> = {
  desktop: "桌面与命令行共用（~/.codex）",
  headless: "隔离运行槽（~/.codex-accounts/<别名>）",
};

/** Codex 作用域：列表内较短的说法。 */
export const CODEX_SCOPE_SHORT: Record<AccountScope, string> = {
  desktop: "共用",
  headless: "隔离槽",
};

/** Codex 作用域：窄窗口或胶囊里的极短说法。 */
export const CODEX_SCOPE_COMPACT: Record<AccountScope, string> = {
  desktop: "共用",
  headless: "隔离槽",
};

/** 切号请求里的作用域说法。 */
export const SWITCH_SCOPE_LABEL: Record<SwitchScope, string> = {
  desktop: "桌面与命令行共用的登录",
  "headless-default": "隔离运行槽的默认账号",
};

/** 状态存储方式；只在抽屉「高级选项」里出现。 */
export const STATE_BACKEND_LABEL: Record<StateBackend, string> = {
  sqlite: "数据库",
  json: "JSON 文件",
};

/** 额度来源说法；正常界面不标实时来源，只有细节对比才写出来。 */
export const CACHE_SOURCE_COPY: Record<
  CodexQuotaSource | AgyQuotaSource | MagpieAnnotationSource,
  string
> = {
  live_http: "实时额度",
  live_rpc: "实时额度",
  rollout_cache: "来自最近会话记录",
  agy_usage_cli: "AGY 额度", project_billing: "GCP 项目计费",
  annotated: "本地标注",
};

/** 恢复能力的诚实说法：一键恢复，但不承诺自动回滚。 */
export const ROLLBACK_NOTE = "出问题时可以一键恢复（不会自动回滚）";

/** 全站唯一一处凭据隔离说明，只出现在切号抽屉脚注。 */
export const ISOLATION_FOOTNOTE = "各设备的账号互相独立，在这里切换不会影响其他设备。";

/** 全站唯一一处 AGY 手动确认说明，只出现在 AGY 切号抽屉头部。 */
export const AGY_MANUAL_NOTE = "AGY 不会自动切号，这一步由你确认";

/** 设备连接方式的短标识，用于侧栏与摘要栏。 */
export function targetKindLabel(target: NodeTarget): string {
  switch (target.kind) {
    case "local":
      return "本机";
    case "wsl":
      return "WSL";
    case "ssh":
      return "SSH";
    default:
      return "设备";
  }
}

/** 设备连接地址；只显示连接方式与目标，不含任何凭据。 */
export function endpointLabel(target: NodeTarget): string {
  return formatNodeEndpoint(target);
}

const ALIAS_PATTERN = /^[\p{L}\p{N}][\p{L}\p{N}._@-]*$/u;

/**
 * 账号别名校验：返回一句能直接放在输入框下方的人话，合法时返回 `null`。
 * 只在失焦或提交时调用，打开弹窗的瞬间不报错。
 */
export function aliasError(alias: string): string | null {
  const value = alias.trim();
  if (value === "") {
    return "请填写账号别名";
  }
  if (value.length > 40) {
    return "别名最多 40 个字符";
  }
  if (!ALIAS_PATTERN.test(value)) {
    return "别名只能用字母、数字、汉字和 . _ - @，且不能以符号开头";
  }
  return null;
}

export const ALIAS_HINT = "使用字母、数字、汉字和 . _ - @，以字母或数字开头。";
export const HEADLESS_ALIAS_HINT = "使用英文字母、数字和 . _ -，不能以 - 开头，也不能叫 .、..、default 或 active。";

export function loginAliasError(alias: string, scope: AccountScope | null, os?: string): string | null {
  if (scope !== "headless") return aliasError(alias);
  const value = alias.trim();
  if (value === "") return "请填写账号别名";
  if (!/^[a-z0-9._][a-z0-9._-]*$/i.test(value) || /^(?:[.]{1,2}|default|active)$/i.test(value)) {
    return HEADLESS_ALIAS_HINT;
  }
  if (os === "windows" && (value.endsWith(".") || /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:[.]|$)/i.test(value))) {
    return "Windows 上的槽位别名不能用系统保留名，也不能以 . 结尾。";
  }
  return null;
}
