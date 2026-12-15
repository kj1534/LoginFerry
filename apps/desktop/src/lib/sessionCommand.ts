// 会话续聊命令：先校验标识，再决定是否采信后端给的命令；两者都立不住就返回 `null`，
// 调用方据此不渲染复制按钮，而不是给出一条跑不通、带占位符或注入字符的命令。

import type { AccountProvider } from "./types";

/**
 * 可以安全拼进命令行的会话标识：非空、不超过 128 字符、以字母或数字开头，
 * 其余只允许 `_ . : -`。会话号、作业号与账号别名都按这个口径校验。
 */
export function isSafeSessionId(id: string): boolean {
  return id.length > 0 && id.length <= 128 && /^[A-Za-z0-9][A-Za-z0-9_.:-]*$/.test(id);
}

/** 校验后的标识：不安全或缺失时返回 `null`，避免把任意文本拼进命令。 */
function safeId(id: string | null | undefined): string | null {
  const text = id?.trim() ?? "";
  return isSafeSessionId(text) ? text : null;
}

/**
 * 命令文本本身是否只含普通字符：出现管道、重定向、命令分隔、变量、反引号或换行就整条作废。
 * `<` / `>` 同时覆盖后端未替换的占位符（如 `<ALT_ALIAS>`）。
 */
function isPlainCommand(text: string): boolean {
  return !/[;|&$`<>\n\r]/.test(text);
}

/** 后端给的命令：空白或没通过 `verify` 校验时当作没给。 */
function verified(
  command: string | null | undefined,
  verify: (text: string) => boolean,
): string | null {
  const text = command?.trim() ?? "";
  return text !== "" && isPlainCommand(text) && verify(text) ? text : null;
}

/** 账号由外层 acct 绑定。只使用本条作业号生成命令，避免照抄旧参数或错误目标。 */
const codexResume = (job: string): string =>
  `acct run codex --for-job ${job} -- cospan continue --id ${job} --wait --prompt "Continue"`;

const codexRestart = (job: string, alias: string): string =>
  `acct run codex ${alias} -- cospan restart ${job}`;

/** 已确认健康的备选别名：单个字符串或一组候选，逐个过标识校验后去重。 */
function confirmedAliases(alternative: string | readonly string[] | null | undefined): string[] {
  const list = typeof alternative === "string" ? [alternative] : (alternative ?? []);
  return [...new Set(list.map((item) => safeId(item)).filter((item): item is string => item !== null))];
}

/** 备选账号：从已确认健康的候选里挑第一个不同于本条账号的别名；没有就留 `null`。 */
export function pickAlternative(
  alternatives: readonly string[],
  alias: string | null,
): string | null {
  return alternatives.find((candidate) => candidate !== alias) ?? null;
}

/**
 * 原号续聊命令：Codex 必须先有安全作业号，AGY 必须先有安全会话号与已确认的工作目录；
 * 只有作业号、没有会话号的 AGY 会话在隔离目录里重起 `agy` 并不等于续聊，因此不给命令。
 * AGY 的续聊命令只采信后端给的那条：后端没给说明它无法确认这个会话能在原目录重开，
 * 前端自己拼一条 `agy --conversation` 只会得到跑不通的命令。
 */
export function resumeCommand(
  command: string | null | undefined,
  provider: AccountProvider,
  jobId: string | null | undefined,
  conversationId: string | null | undefined = null,
  cwd: string | null | undefined = null,
): string | null {
  if (provider === "agy") {
    const conversation = safeId(conversationId);
    if (conversation === null || (cwd?.trim() ?? "") === "") return null;
    return verified(command, (text) => text === `agy --conversation ${conversation}`);
  }
  const job = safeId(jobId);
  return job === null ? null : codexResume(job);
}

/**
 * 跨号重开命令：AGY 没有跨号重开；Codex 需要安全作业号，并且调用方必须拿到已确认健康的备选别名。
 * 没有确认过余量的备选账号时一律返回 `null`，即使后端点了一个别名也不采信：
 * 那可能是已经耗尽或额度未知的账号，照抄出去只会把作业挪到一个跑不动的槽位上。
 */
export function restartCommand(
  command: string | null | undefined,
  provider: AccountProvider,
  jobId: string | null | undefined,
  alternative: string | readonly string[] | null | undefined = null,
): string | null {
  if (provider !== "codex") return null;
  const job = safeId(jobId);
  if (job === null) return null;
  const allowed = confirmedAliases(alternative);
  if (allowed.length === 0) return null;
  // 旧提示仅用于匹配已确认的备选账号，输出始终使用当前 Cospan 支持的参数。
  const hint = command?.trim().replace(/ --account inherit$/, "");
  const alias = allowed.find((candidate) => codexRestart(job, candidate) === hint) ?? allowed[0];
  return codexRestart(job, alias);
}
