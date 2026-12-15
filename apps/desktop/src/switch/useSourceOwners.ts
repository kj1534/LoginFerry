import { useEffect, useState } from "react";
import { serviceCodex } from "../lib/api";
import type { SourceOwnerCandidate, StateBackend } from "../lib/types";
import { codexSourceCandidates } from "./SwitchAdvancedOptions";

export function sourceDetails(details: unknown, backend: StateBackend | "") {
  const raw = backend === "json" ? (details as { json_state?: unknown } | null)?.json_state : details;
  const warnings = (raw as { warnings?: unknown } | null)?.warnings;
  return { sources: codexSourceCandidates(raw), incomplete: !raw || (Array.isArray(warnings) && warnings.length > 0) };
}

export function useSourceOwners(enabled: boolean, id: string, epoch: number, backend: StateBackend | "") {
  const [sources, setSources] = useState<SourceOwnerCandidate[]>([]);
  const [message, setMessage] = useState("");
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    if (!enabled) return;
    let active = true;
    setSources([]);
    setMessage("正在读取工作区来源…");
    void serviceCodex({ node_id: id, action: "status", state_backend: backend || null }).then(result => {
      if (!active) return;
      if (!result.ok || !result.data) throw new Error();
      const data = sourceDetails(result.data.details, backend);
      setSources(data.sources);
      setMessage(data.incomplete ? "工作区来源读取不完整，可重试或手动填写。" :
        data.sources.length ? "" : "没有可选的工作区来源，可使用自动推算。");
    }).catch(() => { if (active) setMessage("没能读取工作区来源，可重试或手动填写。"); });
    return () => { active = false; };
  }, [enabled, id, epoch, backend, retry]);
  return { sources, message, reload: () => setRetry(n => n + 1) };
}
