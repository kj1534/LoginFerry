import type { DiscoveryCandidate, ProbeCandidateResult } from "../lib/types";

/** 每批最多探测的台数。 */
export const BATCH_SIZE = 8;

export type ProbeBatchStatus = "pending" | "running" | "ok" | "failed";

export interface ProbeBatch {
  /** 批次标识：用该批首台候选设备的 id，列表 key 不依赖下标。 */
  id: string;
  candidates: DiscoveryCandidate[];
  status: ProbeBatchStatus;
  results: ProbeCandidateResult[];
  error: string | null;
}

export type ProbePhase = "idle" | "discovering" | "probing" | "done" | "cancelled";

export interface BatchedProbe {
  phase: ProbePhase;
  batches: ProbeBatch[];
  /** 已取得的探测结果，按候选顺序展开。 */
  results: ProbeCandidateResult[];
  checked: number;
  total: number;
  discoveryError: string | null;
  start: () => Promise<void>;
  cancel: () => void;
  resume: () => Promise<void>;
  retryBatch: (index: number) => Promise<void>;
  /** 就地替换某台候选的探测结果：装上 acct 后这一行不必整轮重扫。 */
  updateResult: (next: ProbeCandidateResult, origin?: DiscoveryCandidate) => void;
}

export interface ProbeState {
  phase: ProbePhase;
  batches: ProbeBatch[];
  discoveryError: string | null;
}
