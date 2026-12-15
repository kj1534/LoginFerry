import type { AccountActionData, AccountEntry, AccountImportRequest, AccountProvider, AccountRemoveRequest, AccountRenameRequest, AccountSaveRequest, AccountScope, AccountVerifyRequest, AccountsData, ManagedNode, TerminalOpenRequest } from "../types";
import { failedOutcome, findNodeState, okOutcome, recordOperation, requireObject } from "./runtime";

function actionData(
  action: AccountActionData["action"],
  provider: AccountProvider,
  alias: string,
  scope: AccountScope | null,
  previousAlias: string | null = null,
  verified: boolean | null = null,
): AccountActionData {
  return { action, provider, alias, scope, previous_alias: previousAlias, verified };
}

/** 显式给出 `scope` 时只认那一侧的槽位；省略或 `null` 时按别名匹配。 */
function sameSlot(
  item: AccountEntry,
  provider: AccountProvider,
  alias: string,
  scope: AccountScope | null | undefined,
): boolean {
  if (item.provider !== provider || item.alias !== alias) {
    return false;
  }
  return scope === undefined || scope === null || item.scope === scope;
}


export function handleAccounts(command: string, args: Record<string, unknown>): unknown {
  switch (command) {
    case "list_node_accounts":
    case "account_login": {
      const expected = requireObject<ManagedNode>(args, "expected_node");
      const entry = findNodeState(expected.id);
      if (!entry.node.enabled || JSON.stringify(expected.target) !== JSON.stringify(entry.node.target)
        || entry.node.acct_bin !== expected.acct_bin) throw Error("设备已停用或连接已更改");
      if (command === "list_node_accounts") return okOutcome(entry.accounts);
      const request = requireObject<AccountSaveRequest>(args, "request");
      if (entry.node.target.kind !== "local" || request.node_id !== expected.id) throw Error("浏览器登录仅支持本机");
      const { provider, alias, scope } = request;
      if (!entry.accounts.accounts.some(item => sameSlot(item, provider, alias, scope))) {
        entry.accounts.accounts.push({ provider, alias, scope, active: false, codex_home: null, email: alias + "@example.test" });
      }
      recordOperation("account_login", entry, true, "登录 " + provider + " 账号 " + alias, null);
      return okOutcome(null);
    }
    case "account_save": {
      const request = requireObject<AccountSaveRequest>(args, "request");
      const entry = findNodeState(request.node_id);
      entry.accounts.accounts.push({
        provider: request.provider,
        alias: request.alias,
        scope: request.scope,
        codex_home: request.provider === "codex" ? request.alias : null,
        email: `${request.alias}@example.com`,
        active: false,
      });
      recordOperation("account_save", entry, true, `保存 ${request.provider} 账号 ${request.alias}`, null);
      return okOutcome<AccountsData>(actionData("save", request.provider, request.alias, request.scope));
    }

    case "account_import": {
      const request = requireObject<AccountImportRequest>(args, "request");
      const entry = findNodeState(request.node_id);
      const alias = request.alias ?? "imported";
      const source = request.path.replaceAll("\\", "/");
      const scope = request.provider === "codex"
        ? source.startsWith(entry.headless_root + "/") ? "headless" : "desktop" : null;
      entry.accounts.accounts.push({
        provider: request.provider,
        alias,
        scope,
        codex_home: null,
        email: `${alias}@example.com`,
        active: false,
      });
      recordOperation("account_import", entry, true, `导入 ${request.provider} 账号 ${alias}`, null);
      return okOutcome<AccountsData>(actionData("import", request.provider, alias, scope));
    }

    case "account_verify": {
      const request = requireObject<AccountVerifyRequest>(args, "request");
      const entry = findNodeState(request.node_id);
      const account = entry.accounts.accounts.find((item) =>
        sameSlot(item, request.provider, request.alias, request.scope),
      );
      recordOperation("account_verify", entry, true, `校验 ${request.provider} 账号 ${request.alias}`, null);
      return account
        ? okOutcome<AccountsData>(
            actionData("verify", request.provider, request.alias, request.scope ?? null, null, true),
          )
        : failedOutcome<AccountsData>("未找到该槽位");
    }

    case "account_rename": {
      const request = requireObject<AccountRenameRequest>(args, "request");
      const entry = findNodeState(request.node_id);
      const account = entry.accounts.accounts.find((item) =>
        sameSlot(item, request.provider, request.old_alias, request.scope),
      );
      if (!account) {
        return failedOutcome<AccountsData>("未找到该槽位");
      }
      const next = request.new_alias;
      if (entry.accounts.accounts.some(a => a !== account && sameSlot(a, account.provider, next, account.scope)))
        return failedOutcome("别名已存在", 2);
      if (account.provider === "codex") {
        for (const q of entry.quota.codex) if (q.scope === account.scope && q.alias === account.alias) q.alias = next;
      } else {
        for (const q of entry.quota.agy) if (q.alias === account.alias) q.alias = next;
      }
      account.alias = next;
      recordOperation(
        "account_rename",
        entry,
        true,
        `重命名 ${request.provider} 账号 ${request.old_alias} → ${request.new_alias}`,
        null,
      );
      return okOutcome<AccountsData>(
        actionData("rename", request.provider, request.new_alias, request.scope ?? null, request.old_alias),
      );
    }

    case "account_remove": {
      const request = requireObject<AccountRemoveRequest>(args, "request");
      const entry = findNodeState(request.node_id);
      const remaining = entry.accounts.accounts.filter(
        (item) => !sameSlot(item, request.provider, request.alias, request.scope),
      );
      if (remaining.length === entry.accounts.accounts.length) {
        return failedOutcome<AccountsData>("未找到该槽位");
      }
      entry.accounts.accounts = remaining;
      recordOperation("account_remove", entry, true, `移除 ${request.provider} 账号 ${request.alias}`, null);
      return okOutcome<AccountsData>(
        actionData("remove", request.provider, request.alias, request.scope ?? null),
      );
    }

    case "open_node_terminal": {
      const request = requireObject<TerminalOpenRequest>(args, "request");
      const entry = findNodeState(request.node_id);
      if (request.alias && request.provider && !entry.accounts.accounts.some(a =>
          sameSlot(a, request.provider!, request.alias!, request.scope))) {
        handleAccounts("account_save", { request });
      }
      return null;
    }
  }
}
