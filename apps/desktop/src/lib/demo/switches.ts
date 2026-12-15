import { demoSessions } from "../demoWave3";
import type { AccountProvider, RecoverData, SessionSummary, StateBackend, SwitchAgyRequest, SwitchCodexRequest, SwitchData } from "../types";
import { failedOutcome, findNodeState, okOutcome, recordOperation, requireObject, requireString, verifyExpectedEndpoint, wave3Facts } from "./runtime";

function switchData(
  provider: AccountProvider,
  targetAlias: string,
  scope: SwitchData["scope"],
  dryRun: boolean,
  stateBackend: StateBackend | null = null,
  sessions: SessionSummary[] = [],
): SwitchData {
  // headless-default 不用桌面状态文件；桌面侧沿用请求里的后端，没指定就是默认的 sqlite。
  const backend =
    provider === "codex" && scope !== "headless-default" ? stateBackend ?? "sqlite" : null;
  return {
    dry_run: dryRun,
    provider,
    target_alias: targetAlias,
    scope,
    state_backend: backend,
    actions: dryRun
      ? provider === "agy" ? ["Verify the target credential", "Archive the outgoing credential and activate the target slot"]
        : scope === "headless-default" ? ["Verify the target credential", "Set the default headless Codex account"]
        : ["Update desktop workspace state", "Replace desktop authentication"]
      : ["备份当前状态", "写入目标账号", "重启受影响的进程"],
    // 预检不写盘，AGY 也不保留可回滚副本：两种情况下都没有「一键恢复」承诺。
    rollback_available: !dryRun && provider === "codex",
    // 后端在会话列表为空时整体省略该字段，这里保持一致。
    ...(sessions.length === 0 ? {} : { sessions }),
  };
}

export function handleSwitches(command: string, args: Record<string, unknown>): unknown {
  switch (command) {
    case "switch_codex": {
      const request = requireObject<SwitchCodexRequest>(args, "request");
      const entry = findNodeState(request.node_id);
      verifyExpectedEndpoint(entry, request.expected_endpoint);
      if (entry.status.recovery_required) {
        return failedOutcome("RECOVERY_REQUIRED: 存在未恢复事务，请先执行恢复", 3);
      }
      const exists = entry.accounts.accounts.some(
        (account) =>
          account.provider === "codex" &&
          account.alias === request.alias &&
          account.scope === (request.scope === "headless-default" ? "headless" : "desktop"),
      );
      if (!exists) {
        return failedOutcome(`INVALID_ARGS: 未找到目标 Codex 槽位 ${request.alias}`, 2);
      }
      // 预检只推演计划，绝不改动活跃账号；实操也只动 Codex 一侧。
      if (!request.dry_run) {
        const scope = request.scope === "headless-default" ? "headless" : "desktop";
        if (scope === "desktop") entry.status.providers.codex.active = request.alias;
        for (const account of entry.accounts.accounts) {
          if (account.provider === "codex" && account.scope === scope) {
            account.active = account.alias === request.alias;
          }
        }
      }
      const data = switchData("codex", request.alias, request.scope, request.dry_run,
        request.state_backend, request.dry_run ? [] : demoSessions(wave3Facts(entry), "codex"));
      recordOperation(
        "switch_codex",
        entry,
        true,
        `切换 Codex 到 ${request.alias}`,
        // 来源账号决定沿用哪套工作区，写进记录才能回溯这次换的是哪一份。
        request.source_owner === null ? null : `沿用来源账号 ${request.source_owner} 的工作区`,
        request.dry_run,
      );
      return okOutcome(data);
    }

    case "switch_agy": {
      const request = requireObject<SwitchAgyRequest>(args, "request");
      const entry = findNodeState(request.node_id);
      verifyExpectedEndpoint(entry, request.expected_endpoint);
      if (entry.status.recovery_required) {
        return failedOutcome("RECOVERY_REQUIRED: 存在未恢复事务，请先执行恢复", 3);
      }
      const exists = entry.accounts.accounts.some(
        (account) => account.provider === "agy" && account.alias === request.alias,
      );
      if (!exists) {
        return failedOutcome(`INVALID_ARGS: 未找到目标 AGY 槽位 ${request.alias}`, 2);
      }
      // 预检不改动任何状态。
      if (!request.dry_run) {
        entry.status.providers.agy.active = request.alias;
        for (const q of entry.quota.agy) q.active = q.alias === request.alias;
        for (const account of entry.accounts.accounts) {
          if (account.provider === "agy") {
            account.active = account.alias === request.alias;
          }
        }
      }
      const data = switchData("agy", request.alias, null, request.dry_run, null,
        request.dry_run ? [] : demoSessions(wave3Facts(entry), "agy"));
      // 预检没有真的停任何进程，只能写将来时。
      const stopNote = request.force_stop_external
        ? request.dry_run
          ? "将强制停止外部 AGY 进程"
          : "已强制停止外部 AGY 进程"
        : null;
      recordOperation(
        "switch_agy",
        entry,
        true,
        `切换 AGY 到 ${request.alias}`,
        stopNote,
        request.dry_run,
      );
      return okOutcome(data);
    }

    case "recover_node": {
      const entry = findNodeState(requireString(args, "node_id"));
      if (!entry.reachable) {
        // 连不上设备时恢复必然失败：如实报错，不假装恢复完成。
        recordOperation("recover_node", entry, false, "恢复账号文件", entry.error);
        return failedOutcome(entry.error ?? "节点不可达");
      }
      const requested = (args["provider"] as AccountProvider | null | undefined) ?? null;
      const pending = entry.status.pending_transactions;
      // 指定 Provider 时只清理它自己的事务；自动识别才清空全部。
      const cleared =
        requested === null ? pending : pending.filter((item) => item.provider === requested);
      entry.status.pending_transactions =
        requested === null ? [] : pending.filter((item) => item.provider !== requested);
      entry.status.recovery_required = entry.status.pending_transactions.length > 0;
      const provider: AccountProvider =
        requested ??
        (cleared.some((item) => item.provider === "agy") || pending.some((item) => item.provider === "agy")
          ? "agy"
          : "codex");
      const recovered = cleared.length > 0;
      const data: RecoverData = {
        provider,
        recovered,
        status: recovered ? "recovered" : "clear",
        message: recovered ? "Pending switch resolved" : "No pending switch",
        details: null,
      };
      recordOperation("recover_node", entry, true, `恢复 ${provider} 账号文件`, null);
      return okOutcome(data);
    }
  }
}
