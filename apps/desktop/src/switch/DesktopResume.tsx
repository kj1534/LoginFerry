import { useEffect, useState } from "react";
import { formatLocalTime } from "../lib/format";
import { ipcCall } from "../lib/ipc";
import type { ManagedNode, NodeCallOutcome } from "../lib/types";
import { Button } from "../ui";

type Thread = { thread_id: string; reason: string };
export interface InterruptedTurn extends Thread {
  turn_id: string;
  cwd: string;
  interrupted_at: string;
  confirmation: string;
}
type Plan = { target_alias: string; candidates: InterruptedTurn[]; skipped?: Thread[] };
type Receipt = { thread_id: string; turn_id: string; confirmed: boolean };

const skippedReasons: Record<string, string> = {
  account_scoped: "CLI 无法核实跨账号权限，可回桌面尝试继续", identity_mismatch: "账号绑定不一致",
  identity_unknown: "无法核对原账号", already_submitted: "已提交过接续请求",
  workdir_unavailable: "原工作目录已不可用", turn_unconfirmed: "无法核对中断轮次",
  unsupported_session: "CLI 暂不支持自动接续这类会话",
};

function CopyHandoff({ thread }: { thread: Thread | InterruptedTurn }) {
  const [hint, setHint] = useState("");
  async function copy() {
    const summary = ["原线程 " + thread.thread_id,
      ...("turn_id" in thread ? ["轮次 " + thread.turn_id, "中断时间 " + formatLocalTime(thread.interrupted_at)] : []),
      skippedReasons[thread.reason] ?? "桌面任务中断", "目标 ", "已完成 ", "下一步 "].join("\n");
    try {
      await navigator.clipboard.writeText(summary);
      setHint("已复制交接模板");
    } catch { setHint("无法写入剪贴板，请手动复制线程编号"); }
  }
  return <span className="inline-actions">
    <Button size="sm" variant="ghost" onClick={() => void copy()}>复制交接模板</Button>
    <span role="status" className="field-hint">{hint}</span>
  </span>;
}

interface Props {
  node: ManagedNode;
  target: string;
  enabled: boolean;
  selection: InterruptedTurn | null;
  onSelect: (turn: InterruptedTurn | null, enabled: boolean) => void;
}

export function DesktopResume({ node, target, enabled, selection, onSelect }: Props) {
  const [plan, setPlan] = useState<Plan | null>(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    if (!enabled) return;
    let cancelled = false;
    setPlan(null);
    setError(false);
    ipcCall<NodeCallOutcome<Plan>>("desktop_resume_plan", { expected_node: node, target }).then(r => {
      if (!r.ok || !r.data || r.data.target_alias !== target) throw Error();
      if (!cancelled) setPlan(r.data);
    }).catch(() => { if (!cancelled) setError(true); });
    return () => { cancelled = true; };
  }, [node, target, enabled]);

  return <section className="form-stack" aria-label="接续 Codex 桌面任务">
    <label className="inline-actions">
      <input type="checkbox" name="desktop_resume" checked={enabled} onChange={e => onSelect(null, e.target.checked)} />
      切换后接续一条中断的桌面任务
    </label>
    <p className="field-hint">只向已确认中断的原线程发送一次继续指令，可能消耗新账号额度。若本机 Codex CLI 拒绝跨账号接续或结果未确认，请回桌面查看。应用不会重发。</p>
    {enabled && (error ? <p role="alert" className="field-error">未能核对原线程。检查本机 acct 版本，或取消勾选后只切换账号。</p>
      : !plan ? <p role="status">正在查找近期中断的桌面任务…</p> : <>
        {!plan.candidates.length && <p role="status">没有可自动接续的轮次。取消勾选后可切换账号，再打开桌面端查看原对话。</p>}
        {!!plan.candidates.length && !selection && <p role="status">请选择一条中断任务，或取消勾选后只切换账号。</p>}
        {plan.candidates.map(turn => <div key={turn.confirmation} className="resume-option">
          <label className="inline-actions">
            <input type="radio" name="resume_turn" checked={selection?.confirmation === turn.confirmation}
              onChange={() => onSelect(turn, true)} />
            {formatLocalTime(turn.interrupted_at)} · {turn.cwd}
          </label>
          <div className="setting-row"><span className="field-hint">线程 {turn.thread_id}</span><CopyHandoff thread={turn} /></div>
        </div>)}
        {!!plan.skipped?.length && <details>
          <summary>无法自动接续的线程（{plan.skipped.length}）</summary>
          <p className="field-hint">切换后可先打开桌面端，在原对话中手动继续。如果无法继续，再复制交接模板到新对话，补充目标和进展。模板不含原对话内容。</p>
          {plan.skipped.map(item => <div className="resume-option" key={item.thread_id}>
            <span>{skippedReasons[item.reason] ?? "无法确认是否适合接续"}</span>
            <div className="setting-row"><span className="field-hint">线程 {item.thread_id}</span><CopyHandoff thread={item} /></div>
          </div>)}
        </details>}
      </>)}
  </section>;
}

/** 账号切换已提交。接续是独立操作，无法确认时也不重试切换或接续。 */
export async function resumeTurn(node: ManagedNode, target: string, candidate: InterruptedTurn) {
  try {
    const r = await ipcCall<NodeCallOutcome<Receipt>>("desktop_resume", { expected_node: node, target, candidate });
    if (r.ok && r.data?.thread_id === candidate.thread_id && r.data.turn_id === candidate.turn_id) {
      return r.data.confirmed ? "已确认原线程开始新轮次。" : "已发起接续，尚未确认。请查看原线程，应用不会重发。";
    }
  } catch { /* 进程可能已经收到指令。 */ }
  return "无法确认接续结果。请打开原线程查看，应用不会自动重试。";
}
