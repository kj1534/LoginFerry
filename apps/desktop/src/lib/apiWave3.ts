// Wave 3（定时预热与会话续聊）桌面 IPC 客户端。

import { ipcCall as call } from "./ipc";
import type {
  JobResumePlan, JobsListData, NodeCallOutcome, ScheduleWarmupData,
  ScheduleWarmupEnableRequest, WakeupPlanData,
} from "./types";

export function scheduleWarmupStatus(node_id: string): Promise<NodeCallOutcome<ScheduleWarmupData>> {
  return call<NodeCallOutcome<ScheduleWarmupData>>("schedule_warmup_status", { node_id });
}

export function scheduleWarmupEnable(
  request: ScheduleWarmupEnableRequest,
): Promise<NodeCallOutcome<ScheduleWarmupData>> {
  return call<NodeCallOutcome<ScheduleWarmupData>>("schedule_warmup_enable", { request });
}

export function scheduleWarmupDisable(
  node_id: string,
): Promise<NodeCallOutcome<ScheduleWarmupData>> {
  return call<NodeCallOutcome<ScheduleWarmupData>>("schedule_warmup_disable", { node_id });
}

export function jobsList(
  node_id: string,
  limit?: number | null,
): Promise<NodeCallOutcome<JobsListData>> {
  return call<NodeCallOutcome<JobsListData>>("jobs_list", { node_id, limit: limit ?? null });
}

export function jobsResume(
  node_id: string,
  job_id: string,
  offline?: boolean,
): Promise<NodeCallOutcome<JobResumePlan>> {
  return call<NodeCallOutcome<JobResumePlan>>("jobs_resume", {
    node_id,
    job_id,
    offline: offline ?? false,
  });
}

export function wakeupPlan(
  node_id: string,
  offline?: boolean,
): Promise<NodeCallOutcome<WakeupPlanData>> {
  return call<NodeCallOutcome<WakeupPlanData>>("wakeup_plan", {
    node_id,
    offline: offline ?? false,
  });
}
