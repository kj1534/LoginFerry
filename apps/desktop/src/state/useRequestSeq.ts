// 请求序号守卫：给每次异步查询/预检绑定 `{ kind, nodeId, epoch, seq }`，
// 响应回来时三者全部匹配当前最新值才允许写入状态。

import { useRef } from "react";

export interface RequestTicket {
  kind: string;
  nodeId: string;
  epoch: number;
  seq: number;
}

export interface SeqGuard {
  next: (kind: string, nodeId: string, epoch: number) => RequestTicket;
  isCurrent: (ticket: RequestTicket, currentEpoch: number) => boolean;
  currentSeq: () => number;
}

export function createSeqGuard(): SeqGuard {
  let seq = 0;
  let kind = "", currentNode = "";
  return {
    next(nextKind, nodeId, epoch) {
      seq += 1;
      kind = nextKind;
      currentNode = nodeId;
      return { kind: nextKind, nodeId, epoch, seq };
    },
    isCurrent(ticket, currentEpoch) {
      return ticket.seq === seq && ticket.kind === kind && ticket.nodeId === currentNode && ticket.epoch === currentEpoch;
    },
    currentSeq: () => seq,
  };
}

/** 组件实例级守卫：同一次挂载内共享序号，重挂载自动作废旧 ticket。 */
export function useRequestSeq(): SeqGuard {
  const guard = useRef<SeqGuard | null>(null);
  if (guard.current === null) {
    guard.current = createSeqGuard();
  }
  return guard.current;
}
