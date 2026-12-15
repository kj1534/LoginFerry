import { useNodeLock } from "../state/useNodeLock";
// 定时预热的读写状态：设备或槽位数变化时重读，写入期间槽位数变化只补一次读取。
//
// 所有读写共用递增票据：换设备、槽位数变化或新的写入都会作废在途响应。
// 写入进行中不打断自己：同一设备的槽位数变化只记下「写完补读」，否则写入的结果与忙标志都会丢。

import { useEffect, useRef, useState } from "react";

import { errorMessage, mapOutcomeError } from "../copy/errorCopy";
import { scheduleWarmupStatus } from "../lib/api";
import type { NodeCallOutcome, ScheduleWarmupData } from "../lib/types";
import { snapshotStore } from "../state/snapshotStore";

export type ScheduleNote = { tone: "ok" | "warn"; text: string };

export interface WarmupScheduleState {
  status: ScheduleWarmupData | null;
  loading: boolean;
  busy: boolean;
  note: ScheduleNote | null;
  reload: () => void;
  apply: (
    action: () => Promise<NodeCallOutcome<ScheduleWarmupData>>,
    okText: string,
  ) => Promise<void>;
}

export function useWarmupSchedule(nodeId: string, slotCount: number): WarmupScheduleState {
  const lock = useNodeLock(nodeId);
  const [attempt, setAttempt] = useState(0);
  const [status, setStatus] = useState<ScheduleWarmupData | null>(null);
  const [loading, setLoading] = useState(true);
  const [note, setNote] = useState<ScheduleNote | null>(null);
  const [busy, setBusy] = useState(false);
  const seq = useRef(0);
  /** 写入锁：同一帧内的两次点击也只会发出一次写入。 */
  const writing = useRef(false);
  /** 正在写入的设备：同一设备上的槽位数变化不打断在途写入。 */
  const mutatingNode = useRef<string | null>(null);
  /** 写入期间槽位数变了：写完后补读一次状态。 */
  const refreshAfterWrite = useRef(false);

  /** 读一次状态：票据过期就丢掉响应，不覆盖更新的结果。 */
  const read = (id: string) => {
    const ticket = seq.current;
    setLoading(true);
    scheduleWarmupStatus(id)
      .then((outcome) => {
        if (ticket !== seq.current) return;
        setStatus(outcome.ok ? outcome.data : null);
        if (!outcome.ok) setNote({ tone: "warn", text: mapOutcomeError(outcome).title });
      })
      .catch((error: unknown) => {
        if (ticket !== seq.current) return;
        setStatus(null);
        setNote({ tone: "warn", text: errorMessage(error) || "没能读取定时预热状态" });
      })
      .finally(() => {
        if (ticket === seq.current) setLoading(false);
      });
  };

  useEffect(() => {
    // 同一设备的写入还在路上：只记下「写完补读」，既不打断写入也不发起竞争读取。
    if (mutatingNode.current === nodeId) {
      refreshAfterWrite.current = slotCount > 0;
      return;
    }
    mutatingNode.current = null;
    refreshAfterWrite.current = false;
    writing.current = false;
    seq.current += 1;
    setStatus(null);
    setBusy(false);
    setLoading(slotCount > 0);
    setNote(null);
    if (slotCount > 0) read(nodeId);
    // 换设备或槽位数变化时作废在途读取；写入进行中由写入自己收尾，票据留到它结束。
    return () => {
      if (mutatingNode.current !== nodeId) seq.current += 1;
    };
  }, [nodeId, slotCount, attempt]);

  /**
   * 一次写入：成功的返回值直接刷新状态，失败只落一句人话。
   * 写入前递增票据，让在途的状态读取回来后作废，不覆盖这次写入的结果；写入期间不接受第二次写入。
   * 票据同时管 `busy` 与 `loading`，被作废的写入不会把 `busy` 留成 `true`。
   */
  const apply = async (
    action: () => Promise<NodeCallOutcome<ScheduleWarmupData>>,
    okText: string,
  ) => {
    if (!status || loading || writing.current) return;
    writing.current = true;
    mutatingNode.current = nodeId;
    const ticket = ++seq.current;
    setBusy(true);
    setLoading(false);
    setNote(null);
    try {
      const outcome = await lock.runWithLock("更新定时预热", action);
      if (ticket !== seq.current) return;
      if (outcome.ok && outcome.data) setStatus(outcome.data);
      const reason = outcome.ok && outcome.data ? null : mapOutcomeError(outcome).title;
      setNote(reason === null ? { tone: "ok", text: okText } : { tone: "warn", text: reason });
      snapshotStore.bumpOperationsVersion();
    } catch (error) {
      if (ticket === seq.current) {
        setNote({ tone: "warn", text: errorMessage(error) || "操作没有完成" });
      }
    } finally {
      if (ticket === seq.current) {
        mutatingNode.current = null;
        writing.current = false;
        setBusy(false);
        setLoading(false);
        // 写入期间槽位数变过：补读一次，让状态与新的槽位对齐。
        if (refreshAfterWrite.current) {
          refreshAfterWrite.current = false;
          seq.current += 1;
          read(nodeId);
        }
      }
    }
  };

  return { status, loading, busy: busy || !!lock.busyReason, note, apply, reload: () => setAttempt(v => v + 1) };
}
