import { describe, expect, it, vi } from "vitest";

import type { DiscoveryCandidate, ProbeCandidateResult } from "../lib/types";
import { BATCH_SIZE, createBatchedProbe } from "./useBatchedProbe";

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

function candidates(count: number): DiscoveryCandidate[] {
  return Array.from({ length: count }, (_, index) => ({
    id: `ssh:example-${index}`,
    name: `演示设备 ${index}`,
    target: { kind: "ssh", host: `example-${index}.invalid` },
  }));
}

function ready(candidate: DiscoveryCandidate): ProbeCandidateResult {
  return {
    candidate, ok: true, os: "linux", arch: "x86_64", acct_available: true,
    acct_version: "demo", acct_bin_hint: null, harnesses: ["codex"], error: null,
    connectivity: { state: "ready", summary: null, technical_details: null },
  };
}

describe("分批扫描", () => {
  it("重试失败批次后保留待检查批次，继续扫描跳过已完成批次并丢弃旧响应", async () => {
    const found = candidates(BATCH_SIZE * 2 + 1);
    const started = deferred<void>();
    const cancelledResponse = deferred<ProbeCandidateResult[]>();
    const probe = vi.fn(async (batch: DiscoveryCandidate[]) => batch.map(ready))
      .mockRejectedValueOnce(new Error("合成探测错误"))
      .mockImplementationOnce(() => {
        started.resolve(undefined);
        return cancelledResponse.promise;
      });
    const scan = createBatchedProbe({ discover: async () => found, probe });

    const original = scan.start();
    await started.promise;
    scan.cancel();
    await scan.retryBatch(0);
    expect(scan.getState()).toMatchObject({ phase: "cancelled", batches: [
      { status: "ok" }, { status: "pending" }, { status: "pending" },
    ] });

    cancelledResponse.resolve([]);
    await original;
    expect(scan.getState().batches[1]?.status).toBe("pending");

    await scan.resume();
    expect(scan.getState()).toMatchObject({ phase: "done", batches: [
      { status: "ok" }, { status: "ok" }, { status: "ok" },
    ] });
    expect(probe.mock.calls.map(([batch]) => batch[0]?.id)).toEqual([
      found[0]!.id, found[BATCH_SIZE]!.id, found[0]!.id, found[BATCH_SIZE]!.id, found[BATCH_SIZE * 2]!.id,
    ]);
  });

  it("安装结果可以更新从未返回逐台结果的失败批次，并保持候选顺序", async () => {
    const found = candidates(2);
    const scan = createBatchedProbe({
      discover: async () => found,
      probe: async () => { throw new Error("合成探测错误"); },
    });
    await scan.start();
    expect(scan.getState().batches[0]).toMatchObject({ status: "failed", results: [] });

    const first = ready(found[0]!);
    const second = ready(found[1]!);
    scan.updateResult(second);
    expect(scan.getState().batches[0]?.results).toEqual([second]);
    scan.updateResult(first);
    scan.updateResult(ready(candidates(3)[2]!));
    expect(scan.getState().batches[0]?.results).toEqual([first, second]);
  });

  it("停止单批重试后，该批仍然可以重试", async () => {
    const found = candidates(1);
    const previousRetry = deferred<ProbeCandidateResult[]>();
    const probe = vi.fn(async () => found.map(ready))
      .mockRejectedValueOnce(new Error("合成探测错误"))
      .mockReturnValueOnce(previousRetry.promise);
    const scan = createBatchedProbe({ discover: async () => found, probe });

    await scan.start();
    const retrying = scan.retryBatch(0);
    scan.cancel();
    expect(scan.getState().batches[0]?.status).toBe("failed");
    await scan.retryBatch(0);
    previousRetry.resolve([]);
    await retrying;
    expect(scan.getState().batches[0]).toMatchObject({ status: "ok", results: found.map(ready) });
  });

  it("重试过程中收到安装结果时保留更新的版本", async () => {
    const found = candidates(2);
    const stale = deferred<ProbeCandidateResult[]>();
    const probe = vi.fn(async () => found.map(ready))
      .mockRejectedValueOnce(new Error("合成探测错误"))
      .mockReturnValueOnce(stale.promise);
    const scan = createBatchedProbe({ discover: async () => found, probe });

    await scan.start();
    const retrying = scan.retryBatch(0);
    const installed = { ...ready(found[0]!), acct_version: "demo-new" };
    scan.updateResult(installed);
    stale.resolve(found.map(ready));
    await retrying;
    expect(scan.getState().batches[0]?.results).toEqual([installed, ready(found[1]!)]);
  });
});

it("retries partial replies and rejects duplicates and mismatched endpoints", async () => {
  const [a, b] = candidates(2);
  const wrong = { ...a, target: b.target };
  const scan = createBatchedProbe({ discover: async () => [a, b],
    probe: vi.fn(async () => [ready(a), ready(b)]).mockResolvedValueOnce([ready(a)])
      .mockResolvedValueOnce([ready(wrong), ready(b), ready(b)]) });
  await scan.start();
  expect(scan.getState().batches[0]).toMatchObject({ status: "failed", results: [ready(a)] });
  scan.updateResult(ready(wrong));
  expect(scan.getState().batches[0].results).toEqual([ready(a)]);
  await scan.retryBatch(0);
  expect(scan.getState().batches[0].status).toBe("failed");
  await scan.retryBatch(0);
  expect(scan.getState().batches[0]).toMatchObject({ status: "ok", results: [ready(a), ready(b)] });
});

it("ignores an install from a previous discovery even if its ID is reused", async () => {
  const scan = createBatchedProbe({ discover: async () => candidates(1), probe: async items => items.map(ready) });
  await scan.start();
  const origin = scan.getState().batches[0].candidates[0];
  await scan.start();
  scan.updateResult({ ...ready(origin), acct_version: "old" }, origin);
  expect(scan.getState().batches[0].results[0].acct_version).toBe("demo");
});
