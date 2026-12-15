import type { RefreshNode } from "../state/snapshotMerge";
import { useEffect, useEffectEvent, useRef, useState } from "react";

import { CODEX_SCOPE_SHORT, PROVIDER_NAME } from "../copy/glossary";
import { deviceActionReason } from "../lib/connectivity";
import { formatClockTime } from "../lib/format";
import { accountEntries } from "../lib/view";
import type { PendingLogin } from "../state/pendingLogin";
import { addedAliases, canWatchLogin, dismissPendingLogin, pendingLoginKey, usePendingLogins } from "../state/pendingLogin";
import { accountVerify, listNodeAccounts } from "../lib/api";
import { actionData } from "../lib/view";
import { getNodeLock, withNodeLock } from "../state/useNodeLock";
import { connectionKey } from "../state/snapshotMerge";
import { listPendingLogins } from "../state/pendingLogin";
import { snapshotStore } from "../state/snapshotStore";
import { Button, InlineNotice } from "../ui";
import { LoginStepList } from "./LoginStepList";

interface LoginPendingBannerProps {
  nodeId: string;
  onRefreshNode: RefreshNode;
  onHighlight: (alias: string, pending: PendingLogin) => void;
}

type CheckResult = { tone: "ok" | "none" | "warn"; text: string };

export function LoginPendingBanner(props: LoginPendingBannerProps) {
  const entries = usePendingLogins(props.nodeId);
  return entries.map((pending) => (
    <LoginAttempt key={`${pendingLoginKey(pending)}:${pending.openedAt}`} {...props} pending={pending} />
  ));
}

function LoginAttempt({ nodeId, pending, onRefreshNode, onHighlight }: LoginPendingBannerProps & { pending: PendingLogin }) {
  const [checking, setChecking] = useState(false);
  const [result, setResult] = useState<CheckResult | null>(null);
  const complete = result?.tone === "ok";
  const watchable = canWatchLogin(pending);
  const [expired, setExpired] = useState(false);
  const checkingRef = useRef(false);

  useEffect(() => {
    if (!complete) return;
    const timer = window.setTimeout(() => dismissPendingLogin(pending), 4000);
    return () => window.clearTimeout(timer);
  }, [complete, pending]);

  const check = async (automatic = false, cancelled = () => false) => {
    const current = () => !cancelled() && listPendingLogins(nodeId).includes(pending);
    if (checkingRef.current || complete || !current()) return;
    checkingRef.current = true;
    if (!automatic) setChecking(true);
    try {
      if (automatic) {
        const { nodes, readingNodes } = snapshotStore.getState();
        const node = nodes.find(item => item.id === nodeId);
        if (!watchable || readingNodes?.[nodeId] || getNodeLock(nodeId) || !node?.enabled
          || connectionKey(node) !== pending.connection) return;
        const list = await listNodeAccounts(node);
        if (!current() || !list.ok || addedAliases(pending, accountEntries(list.data)).length === 0) return;
        if (getNodeLock(nodeId) || snapshotStore.getState().readingNodes?.[nodeId]) return;
        setChecking(true);
      }
      const result = await onRefreshNode(nodeId);
      if (!current()) return;
      if (result.kind !== "updated") throw new Error();
      const latest = result.snapshot;
      if (connectionKey(latest.node) !== pending.connection || deviceActionReason(latest) || !latest.accounts.ok) throw new Error();
      const accounts = accountEntries(latest.accounts.data);
      const [added] = addedAliases(pending, accounts);
      const [matched] = addedAliases({ ...pending, baselineAliases: [] }, accounts);
      if (matched && (!pending.trusted || !added)) {
        if (automatic) return;
        const outcome = await withNodeLock(nodeId, "验证账号", () => accountVerify({
          node_id: nodeId, provider: pending.provider, scope: pending.scope, alias: matched,
        }));
        snapshotStore.bumpOperationsVersion();
        if (!current()) return;
        const action = actionData(outcome.data);
        if (!outcome.ok || !action?.verified || action.action_required || action.action !== "verify"
          || action.alias !== matched || action.scope !== pending.scope || action.provider !== pending.provider) {
          setResult({ tone: "warn", text: "尚未确认账号可用。请在账号菜单中完成验证。" });
          return;
        }
        onHighlight(matched, pending);
        setResult({ tone: "ok", text: "已确认账号可用，无法判断是否为本次新增。" });
        return;
      }
      const alias = added;
      if (alias === undefined) {
        if (automatic) return;
        setResult({ tone: "none", text: "还没看到新账号。确认终端里已经登录完成，再检查一次。" });
        return;
      }
      onHighlight(alias, pending);
      setResult({ tone: "ok", text: `已添加 ${alias}，可以在这台设备上切换了。` });
    } catch {
      if (current()) setResult({ tone: "warn", text: "这次没能读取账号。确认设备在线后，再检查一次。" });
    } finally {
      checkingRef.current = false;
      if (current()) setChecking(false);
    }
  };

  const poll = useEffectEvent((cancelled: () => boolean) => check(true, cancelled));
  useEffect(() => {
    if (complete || !watchable) return;
    const deadline = Date.parse(pending.openedAt) + 5 * 60_000;
    let cancelled = false;
    let timer: number;
    const tick = async () => {
      if (cancelled) return;
      if (!Number.isFinite(deadline) || Date.now() >= deadline) {
        setExpired(true);
        return;
      }
      await poll(() => cancelled);
      if (!cancelled) timer = window.setTimeout(tick, 5000);
    };
    timer = window.setTimeout(tick, 2000);
    return () => { cancelled = true; window.clearTimeout(timer); };
  }, [complete, pending, watchable]);

  return (
    <InlineNotice tone={complete ? "ok" : result?.tone === "warn" ? "warn" : "sunken"}
      action={<div className="login-actions">
        {pending.alias === null ? null : (
          <Button variant="ghost" size="sm" onClick={() => void check()}
            {...(checking || complete ? { disabledReason: checking ? "正在检查…" : "已确认登录" } : {})}>
            {watchable ? "检查登录结果" : "验证已有账号"}
          </Button>
        )}
        <Button variant="ghost" size="sm" onClick={() => dismissPendingLogin(pending)}>
          {complete ? "关闭" : "停止跟踪"}
        </Button>
      </div>}>
      <div className="login-attempt">
        <strong>{PROVIDER_NAME[pending.provider]} · {pending.scope === null ? "AGY 账号槽" : CODEX_SCOPE_SHORT[pending.scope]} · {pending.alias ?? "未填写别名"}</strong>
        <p className="field-hint">终端打开于 {formatClockTime(pending.openedAt)}</p>
        {pending.command === null ? null : <code>{pending.command}</code>}
        {pending.alias === null ? (
          <p>这次只打开了普通终端。重新添加账号并填写别名，即可运行登录命令。</p>
        ) : <LoginStepList checking={checking} complete={complete} />}
        {!complete && pending.alias && <p className="field-hint">
          {watchable
            ? expired ? "自动检查已结束，可手动检查登录结果。" : "在账号列表中自动检查新增账号，最多 5 分钟。"
            : "同名账号或缺少初始列表，无法自动确认本次登录。主动验证可能更新凭据，只能确认账号可用。"}
        </p>}
        <div role="status">{result?.text}</div>
      </div>
    </InlineNotice>
  );
}
