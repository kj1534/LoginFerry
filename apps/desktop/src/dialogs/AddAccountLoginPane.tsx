// 本机使用原生 CLI 的浏览器授权。需要交互或连接远端时保留独立终端。
import { useEffect, useId, useRef, useState } from "react";

import type { UiError } from "../copy/errorCopy";
import { mapRuntimeError } from "../copy/errorCopy";
import { ALIAS_HINT, HEADLESS_ALIAS_HINT, loginAliasError } from "../copy/glossary";
import { withNodeLock } from "../state/useNodeLock";
import { connectionKey } from "../state/snapshotMerge";
import { snapshotStore } from "../state/snapshotStore";
import { accountLogin, openNodeTerminal } from "../lib/api";
import type { AccountProvider, AccountScope, ManagedNode } from "../lib/types";
import { accountEntries } from "../lib/view";
import { setPendingLogin } from "../state/pendingLogin";
import { Button, ErrorBlock } from "../ui";

export type AddAccountLoginPaneProps = {
  node: ManagedNode;
  onBrowserPending: (pending: boolean) => void;
  trusted: boolean;
  connection: string;
  disabledReason: string | null;
  provider: AccountProvider;
  scope: AccountScope | null;
  os?: string | undefined;
  /** 打开终端前的账号别名基线，用于之后判断「有没有新增」。 */
  baselineAliases: string[];
  /** 终端打开成功、待确认登录已登记后调用，用来关闭弹窗。 */
  onOpened: () => void;
};

export function AddAccountLoginPane({
  node, trusted, connection, disabledReason, onBrowserPending,
  provider,
  scope,
  os,
  baselineAliases,
  onOpened,
}: AddAccountLoginPaneProps) {
  const [alias, setAlias] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [failure, setFailure] = useState<UiError | null>(null);
  const [opening, setOpening] = useState<"browser" | "terminal" | null>(null);
  const busy = opening !== null;
  const nodeId = node.id;
  const mounted = useRef(false);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
  const aliasId = useId();
  const hintId = useId();
  const aliasRef = useRef<HTMLInputElement | null>(null);

  const validate = (value: string): string | null =>
    loginAliasError(value, scope, os);

  const sameEndpoint = () => {
    const latest = snapshotStore.getState().nodes.find(row => row.id === nodeId);
    return latest?.enabled && connectionKey(latest) === connection;
  };

  const open = async (mode: "browser" | "terminal") => {
    setSubmitted(true);
    const invalid = validate(alias);
    setProblem(invalid);
    if (invalid !== null) {
      aliasRef.current?.focus();
      return;
    }
    setOpening(mode);
    setFailure(null);
    const trimmed = alias.trim();
    const request = { node_id: nodeId, provider, alias: trimmed, scope };
    try {
      if (!sameEndpoint()) throw new Error("设备已停用或连接已更改，请刷新后重试。");
      if (mode === "browser") {
        onBrowserPending(true);
        const result = await withNodeLock(nodeId, "等待浏览器登录", () => accountLogin(node, request));
        snapshotStore.bumpOperationsVersion();
        if (!result.ok) {
          // 浏览器只确认授权回调。回执丢失时可以核对列表，不能把原有的同名账号当成新登录。
          const nextAction = result.error ?? "请核对账号列表，或改用终端登录。";
          if (mounted.current) setFailure({ title: "未能确认登录结果", nextAction, detail: "" });
          else snapshotStore.setBackgroundNotice({ tone: "warn", text: node.name + " · " + trimmed + " " + nextAction });
          return;
        }
        // 只有已核对的原生登录动作才能确认同名账号的重新授权。
        const read = sameEndpoint() ? await snapshotStore.refreshNodeState(nodeId, request) : null;
        const confirmed = read?.kind === "updated" && sameEndpoint() && read.snapshot.accounts.ok
          && accountEntries(read.snapshot.accounts.data).some(row => row.provider === provider
            && row.scope === scope && row.alias === trimmed);
        snapshotStore.setBackgroundNotice({
          tone: confirmed ? "ok" : "warn",
          text: node.name + " · " + trimmed + (confirmed ? " 已登录，账号列表已更新。" : " 登录命令已完成，账号列表尚未确认。请刷新状态并核对设备。"),
        });
        if (mounted.current) onOpened();
        return;
      }
      await withNodeLock(nodeId, "打开登录终端", () => openNodeTerminal(request));
      const current = snapshotStore.getState().nodes.find(node => node.id === nodeId);
      if (!current?.enabled || connectionKey(current) !== connection) {
        snapshotStore.setBackgroundNotice({
          tone: "warn",
          text: current
            ? "终端已打开，但设备连接已变更，本次登录未跟踪。"
            : "终端已打开，但设备已移除，本次登录未跟踪。",
        });
        return;
      }
      setPendingLogin({ trusted, connection, caseInsensitive: os?.toLowerCase() === "windows",
        nodeId,
        provider,
        scope,
        alias: trimmed,
        command: `acct accounts login ${provider} ${trimmed}${scope === null ? "" : ` --scope ${scope}`}`,
        openedAt: new Date().toISOString(),
        baselineAliases,
      });
      onOpened();
    } catch (error) {
      if (mounted.current) setFailure(mode === "browser" ? {
        title: "未收到完整的登录结果",
        nextAction: "即使浏览器已完成授权，也请先刷新状态，核对目标账号是否已经保存。",
        detail: "",
      } : mapRuntimeError(error, "打不开登录终端"));
      else snapshotStore.setBackgroundNotice({ tone: "warn", text: node.name + " · " + trimmed + " 登录未确认，请刷新状态后重试。" });
    } finally {
      if (mounted.current) {
        setOpening(null);
        onBrowserPending(false);
      }
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-3)" }}>
      <p className="field-hint">
        {scope === "desktop"
          ? "这次登录会替换 ~/.codex 里的凭据，桌面与命令行共用的登录都会变更。若要保留当前账号，请先用「保存当前登录」。"
          : scope === "headless"
            ? "将在 ~/.codex-accounts/<别名> 对应的隔离运行槽中登录。桌面与命令行继续使用共用登录。"
            : "AGY 在隔离目录中登录，默认端保持当前账号。使用 GCP 项目时，在原生登录流程选择 Google Cloud 和 Pay As You Go，再选择项目。可为同一邮箱的不同凭据分别填写别名。"}
      </p>
      <div>
        <label htmlFor={aliasId} style={{ display: "block", marginBottom: "var(--sp-1)" }}>
          账号别名
        </label>
        <input
          id={aliasId}
          ref={aliasRef}
          name="alias"
          required
          className="field-input"
          value={alias} disabled={busy}
          spellCheck={false}
          autoComplete="off"
          aria-invalid={problem !== null}
          aria-describedby={hintId}
          onChange={(event) => { setAlias(event.target.value); setProblem(null); setSubmitted(false); setFailure(null); }}
          onBlur={() => setProblem(validate(alias))}
          placeholder="例如 work"
        />
        <p id={hintId} className={problem === null ? "field-hint" : "field-error"}>
          {problem ?? (scope === "headless" ? HEADLESS_ALIAS_HINT : ALIAS_HINT)}
        </p>
      </div>
      <p role="status" className="field-hint">
        {node.target.kind === "local"
          ? opening === "browser" ? "在浏览器完成授权后，应用会等待原生程序保存凭据。最多等待 5 分钟，转到后台仍会检查。"
            : "授权后会自动保存并核对账号。若需在终端选择项目或输入验证码，请使用终端登录。"
          : "远端登录需要在设备终端完成。返回此设备页可自动检查新增账号。"}
      </p>
      <div className="login-actions">
        {node.target.kind === "local" && (
          <Button variant="primary" onClick={() => void open("browser")} disabled={busy} {...(disabledReason ? { disabledReason } : {})}>
            {opening === "browser" ? "等待浏览器授权…" : "在浏览器中登录"}
          </Button>
        )}
        <Button data-login="terminal" variant={node.target.kind === "local" ? "secondary" : "primary"}
          onClick={() => void open("terminal")} disabled={busy} {...(disabledReason ? { disabledReason } : {})}>
          {opening === "terminal" ? "正在打开终端…" : "打开登录终端"}
        </Button>
      </div>
      <div role="alert">
        {submitted && problem && <span className="sr-only">{problem}</span>}
        {failure === null ? null : (
          <ErrorBlock title={failure.title} nextAction={failure.nextAction} detail={failure.detail}
            actions={<Button size="sm" disabled={busy} onClick={async () => {
              if (!sameEndpoint()) return;
              const check = await snapshotStore.refreshNodeState(nodeId);
              const seen = check.kind === "updated" && sameEndpoint() && check.snapshot.accounts.ok
                && accountEntries(check.snapshot.accounts.data).some(a => a.provider === provider && a.scope === scope && a.alias === alias.trim());
              if (!mounted.current) return;
              if (!seen) {
                setFailure({ title: "账号列表尚未确认", nextAction: "检查设备连接和登录状态，再重试授权。", detail: "" });
                return;
              }
              snapshotStore.setBackgroundNotice({ tone: "warn", text: node.name + " · " + alias.trim() + " 已在账号列表中。请验证可用性，以确认登录状态。" });
              onOpened();
            }}>核对账号列表</Button>} />
        )}
      </div>
    </div>
  );
}
