import { ArrowRight } from "lucide-react";
import type { AccountEntry, AccountProvider, QuotaData, SwitchScope } from "../lib/types";
import { agyReading, isGcpFallback } from "../lib/quotaView";
import { aliasLabel } from "../workbench/accountRows";
import { Windows } from "../workbench/AccountLine";

export type ChangeCompareProps = {
  provider: AccountProvider;
  scope: SwitchScope | null;
  currentAlias: string | null;
  targetAlias: string;
  quota: QuotaData | null;
  targetAccount: AccountEntry | null;
  confirmed: boolean;
};

export function ChangeCompare({ provider, scope, currentAlias, targetAlias, targetAccount, quota, confirmed }: ChangeCompareProps) {
  const entry = provider === "agy" ? agyReading(quota, targetAlias)
    : quota?.codex.find(item => item.alias === targetAlias && item.scope === (scope === "desktop" ? "desktop" : "headless"));
  return <section aria-label="切换前后的账号对比" className="switch-summary">
    <div className="switch-compare">
      <div><span>{confirmed ? "切换前" : "当前"}</span>
        <strong>{aliasLabel(provider, currentAlias)}</strong></div>
      <ArrowRight size={19} />
      <div><span>目标账号</span>
        <strong>{aliasLabel(provider, targetAlias)}</strong></div>
    </div>
    {targetAccount?.email && <p className="quiet">{targetAccount.email}</p>}
    {isGcpFallback(targetAccount)
      ? <p>GCP 按项目计费 · {targetAccount?.project_id} {targetAccount?.location}</p>
      : entry && !entry.error && <Windows entry={entry} alias={targetAlias} />}
  </section>;
}
