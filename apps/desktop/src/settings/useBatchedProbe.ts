import { targetKey } from "../state/snapshotMerge";
// 分批只读探测：先列出候选设备，再每批最多 8 台调用 `probe_nodes`。
//
// 进度只统计已取得有效结果的设备。停止扫描会作废在途结果，已完成的批次可继续使用。
// 某一批失败只影响该批：失败批次留在状态里可以单独重试，其余批次照常继续。
// 每次扫描与重试都拿一张递增的票据，取消与卸载也会推高票据：过期响应一律不落状态。

import { useEffect, useMemo, useState, useSyncExternalStore } from "react";

import { errorMessage } from "../copy/errorCopy";
import { discoverNodes, probeNodes } from "../lib/api";
import type { DiscoveryCandidate, ProbeCandidateResult } from "../lib/types";

import { BATCH_SIZE, type BatchedProbe, type ProbeBatch, type ProbeState } from "./probeTypes";
export * from "./probeTypes";

const IDLE: ProbeState = { phase: "idle", batches: [], discoveryError: null };

function toBatches(candidates: readonly DiscoveryCandidate[]): ProbeBatch[] {
  const batches: ProbeBatch[] = [];
  for (let index = 0; index < candidates.length; index += BATCH_SIZE) {
    const slice = candidates.slice(index, index + BATCH_SIZE);
    batches.push({
      id: slice[0]?.id ?? `batch-${index}`,
      candidates: slice,
      status: "pending",
      results: [],
      error: null,
    });
  }
  return batches;
}

function patch(batches: readonly ProbeBatch[], index: number, next: Partial<ProbeBatch>): ProbeBatch[] {
  return batches.map((batch, position) => (position === index ? { ...batch, ...next } : batch));
}

function failureText(error: unknown): string {
  return errorMessage(error) || "这一批没检查成功";
}

interface ProbeFetchers {
  discover: () => Promise<DiscoveryCandidate[]>;
  probe: (candidates: DiscoveryCandidate[]) => Promise<ProbeCandidateResult[]>;
}

/** 每次扫描、重试和继续都持有独立票据。停止后，旧响应不得写入当前结果。 */
export function createBatchedProbe(fetchers: ProbeFetchers) {
  let state = IDLE;
  let generation = 0;
  const listeners = new Set<() => void>();

  function commit(next: ProbeState) {
    state = next;
    for (const listener of listeners) listener();
  }

  function setBatch(index: number, next: Partial<ProbeBatch>) {
    commit({ ...state, batches: patch(state.batches, index, next) });
  }

  function finish() {
    const phase = state.batches.some((batch) => batch.status === "pending") ? "cancelled" : "done";
    commit({ ...state, phase });
  }

  async function probeOne(ticket: number, index: number) {
    const batch = state.batches[index];
    if (ticket !== generation || batch === undefined) return false;
    setBatch(index, { status: "running" });
    try {
      const results = await fetchers.probe(batch.candidates);
      if (ticket !== generation) return false;
      // 保留探测在途时安装 acct 已写回的较新结果。
      const previous = new Set(batch.results);
      const current = state.batches[index]?.results ?? [];
      const updated = current.filter((result) => !previous.has(result));
      const valid = results.filter(({ candidate }) => batch.candidates.some(item =>
        item.id === candidate.id && targetKey(item.target) === targetKey(candidate.target))
        && results.filter(r => r.candidate.id === candidate.id).length === 1);
      const complete = valid.length === results.length && valid.length === batch.candidates.length;
      setBatch(index, { status: complete ? "ok" : "failed",
        error: complete ? null : "部分设备没有返回匹配的结果，请重试这一批",
        results: resultsInOrder(batch, [...current, ...valid, ...updated]) });
    } catch (error) {
      if (ticket !== generation) return false;
      setBatch(index, { status: "failed", error: failureText(error) });
    }
    return true;
  }

  async function runPending(ticket: number) {
    for (const [index, batch] of state.batches.entries()) {
      if (batch.status === "pending" && !(await probeOne(ticket, index))) return;
    }
    if (ticket === generation) finish();
  }

  async function start() {
    if (state.phase === "discovering" || state.phase === "probing") return;
    const ticket = ++generation;
    commit({ phase: "discovering", batches: [], discoveryError: null });
    let candidates: DiscoveryCandidate[];
    try {
      candidates = await fetchers.discover();
      if (new Set(candidates.map(candidate => candidate.id)).size !== candidates.length) {
        throw new Error("候选设备标识重复，请检查连接配置。");
      }
    } catch (error) {
      if (ticket === generation) commit({ ...IDLE, discoveryError: failureText(error) });
      return;
    }
    if (ticket !== generation) return;
    commit({ phase: "probing", batches: toBatches(candidates), discoveryError: null });
    await runPending(ticket);
  }

  function cancel() {
    if (state.phase !== "discovering" && state.phase !== "probing") return;
    generation += 1;
    commit({
      ...state,
      phase: "cancelled",
      batches: state.batches.map((batch) => batch.status === "running"
        ? { ...batch, status: batch.error === null ? "pending" : "failed" }
        : batch),
    });
  }

  async function resume() {
    if (state.phase !== "cancelled" || !state.batches.some((batch) => batch.status === "pending")) return;
    const ticket = ++generation;
    commit({ ...state, phase: "probing" });
    await runPending(ticket);
  }

  async function retryBatch(index: number) {
    if (state.phase !== "cancelled" && state.phase !== "done") return;
    if (state.batches[index]?.status !== "failed") return;
    const ticket = ++generation;
    commit({ ...state, phase: "probing" });
    if (await probeOne(ticket, index) && ticket === generation) finish();
  }

  function updateResult(next: ProbeCandidateResult, origin?: DiscoveryCandidate) {
    const index = state.batches.findIndex((batch) =>
      batch.candidates.some((candidate) => candidate.id === next.candidate.id && (!origin || candidate === origin) && targetKey(candidate.target) === targetKey(next.candidate.target)),
    );
    const batch = state.batches[index];
    if (batch === undefined) return;
    setBatch(index, { results: resultsInOrder(batch, [...batch.results, next]) });
  }

  return {
    getState: () => state,
    subscribe: (listener: () => void) => {
      listeners.add(listener);
      return () => { listeners.delete(listener); };
    },
    start, cancel, resume, retryBatch, updateResult,
  };
}

function resultsInOrder(batch: ProbeBatch, results: ProbeCandidateResult[]): ProbeCandidateResult[] {
  const byId = new Map(results.map((result) => [result.candidate.id, result]));
  return batch.candidates.flatMap(({ id }) => {
    const result = byId.get(id);
    return result === undefined ? [] : [result];
  });
}

export function useBatchedProbe(): BatchedProbe {
  const [probe] = useState(() => createBatchedProbe({ discover: discoverNodes, probe: probeNodes }));
  const state = useSyncExternalStore(probe.subscribe, probe.getState, probe.getState);
  useEffect(() => probe.cancel, [probe]);

  const results = useMemo(() => state.batches.flatMap((batch) => batch.results), [state.batches]);
  const total = state.batches.reduce((sum, batch) => sum + batch.candidates.length, 0);
  const checked = state.batches.reduce(
    (sum, batch) => sum + batch.results.length,
    0,
  );

  const { start, cancel, resume, retryBatch, updateResult } = probe;
  return { ...state, results, checked, total, start, cancel, resume, retryBatch, updateResult };
}
