import type { AccountProvider, ErrorInfo, NodeSnapshot } from "../lib/types";
import { Button, InlineNotice } from "./index";
import type { RefreshNode } from "../state/snapshotMerge";

import { providerProblem, quotaAction } from "../lib/quotaProblems";
export { providerProblem };

export function ProviderIssue({ snapshot, provider, retry }: {
  snapshot: NodeSnapshot; provider: AccountProvider; retry: RefreshNode;
}) {
  const problem = providerProblem(snapshot, provider);
  if (!problem || snapshot.connectivity.state !== "ready") return null;
  return <InlineNotice tone="warn" action={<Button size="sm" onClick={() => void retry(snapshot.node.id)}>重试额度</Button>}>
    {provider === "codex" ? "Codex" : "AGY"} 额度读取不完整，{problem}
  </InlineNotice>;
}

export function QuotaIssue({ entry }: { entry: { error: ErrorInfo | null; ordinary_usage_allowed?: boolean | null } | null }) {
  if (entry?.error) return <span className="quota-issue" title={entry.error.message}>
    {quotaAction(entry.error)}
  </span>;
  if (entry?.ordinary_usage_allowed === false) return <span className="quota-issue">普通用量受限</span>;
  return null;
}
