import { jobsListOutcome, jobsResumeOutcome, scheduleDisable, scheduleEnable, scheduleStatus, wakeupPlanOutcome } from "../demoWave3";
import { isAccountsList } from "../types";
import type { ManagedNode, QuotaQuery, QuotaData, FleetSnapshot, ScheduleWarmupEnableRequest, WarmupData, WarmupRequest } from "../types";
import { iso } from "./fixtures";
import { enabledStates, findNodeState, fleetGateways, okOutcome, recordOperation, requireObject, requireString, snapshotOf, wave3Facts } from "./runtime";

export function handleFleet(command: string, args: Record<string, unknown>): unknown {
  switch (command) {
    case "fleet_refresh": {
      const snapshots = enabledStates().map(snapshotOf);
      return {
        nodes: snapshots,
        magpie_gateways: fleetGateways(snapshots),
        summary: {
          total_nodes: snapshots.length,
          online_nodes: snapshots.filter((snapshot) => snapshot.reachable).length,
          pending_recovery_nodes: snapshots.filter(
            (snapshot) => snapshot.status.data?.recovery_required === true,
          ).length,
          codex_slots_count: snapshots.reduce(
            (total, snapshot) => total + (snapshot.status.data?.providers.codex.headless_slots.length ?? 0),
            0,
          ),
          agy_accounts_count: snapshots.reduce((total, snapshot) => {
            const data = snapshot.accounts.data;
            if (!data || !isAccountsList(data)) {
              return total;
            }
            return total + data.accounts.filter((account) => account.provider === "agy").length;
          }, 0),
        },
        generated_at: iso(),
      } satisfies FleetSnapshot;
    }

    case "refresh_node_state": {
      const snapshot = snapshotOf(findNodeState(requireString(args, "node_id")));
      return { ...snapshot, quota: { ok: true, data: null, error: null, exit_code: null },
        doctor: { ok: true, data: null, error: null, exit_code: null } };
    }

    case "query_doctor":
      return snapshotOf(findNodeState(requireObject<ManagedNode>(args, "expected_node").id)).doctor;

    case "query_quota": {
      const snapshot = snapshotOf(findNodeState(requireObject<ManagedNode>(args, "expected_node").id));
      const query = requireObject<QuotaQuery>(args, "query");
      const data = snapshot.quota.data;
      if (!data) return snapshot.quota;
      const filtered: QuotaData = { codex: [], agy: [], magpie: null };
      if (query.provider === "codex") {
        filtered.codex = data.codex.filter(a => a.alias === query.alias && a.scope === query.scope);
        if (data.codex_error) filtered.codex_error = data.codex_error;
      } else if (query.provider === "agy") {
        filtered.agy = data.agy.filter(a => a.alias === query.alias);
        if (data.agy_error) filtered.agy_error = data.agy_error;
      } else {
        filtered.magpie = data.magpie;
        if (data.magpie_gateways) filtered.magpie_gateways = data.magpie_gateways;
      }
      return okOutcome(filtered);
    }

    case "refresh_node":
      return snapshotOf(findNodeState(requireString(args, "node_id")));

    case "warmup_codex": {
      const request = requireObject<WarmupRequest>(args, "request");
      const entry = findNodeState(request.node_id);
      const slots = wave3Facts(entry).codex_aliases;
      const aliases = request.all || request.aliases.length === 0 ? slots : request.aliases;
      // 整批一次返回：不存在的账号带错误，其余照常给额度，便于预览部分失败。
      const data: WarmupData = {
        results: aliases.map((alias) => ({
          alias,
          windows: entry.quota.codex.find((item) => item.alias === alias && item.scope === "headless")?.windows ?? {
            "5h": null,
            "7d": null,
          },
          error: slots.includes(alias)
            ? null
            : { code: "ACCOUNT_NOT_FOUND", message: `没有找到账号 ${alias}`, details: null },
        })),
      };
      const failed = data.results.filter((result) => result.error !== null).length;
      const successes = data.results.length - failed;
      recordOperation(
        "warmup_codex",
        entry,
        failed === 0,
        `预热 Codex 账号：${aliases.join("、")}${failed === 0 ? "" : `，${failed} 个没成功`}`,
        null,
      );
      if (failed === 0) {
        return okOutcome(data);
      }
      // 混合批次返回退出码 5；全部失败时与 CLI `Batch::finish` 一致，落底层失败码 2。
      return successes > 0
        ? { ok: false, data, error: "PARTIAL_FAILURE: 部分账号预热失败", exit_code: 5 }
        : { ok: false, data, error: "ACCOUNT_NOT_FOUND: 没有找到可预热的账号", exit_code: 2 };
    }

    case "schedule_warmup_status":
      return scheduleStatus(wave3Facts(findNodeState(requireString(args, "node_id"))));

    case "schedule_warmup_enable": {
      const request = requireObject<ScheduleWarmupEnableRequest>(args, "request");
      const entry = findNodeState(request.node_id);
      const outcome = scheduleEnable(wave3Facts(entry), request);
      const cadence =
        request.cron ?? (request.interval_mins === null ? "默认间隔" : `每 ${request.interval_mins} 分钟`);
      recordOperation("schedule_warmup_enable", entry, outcome.ok, `定时预热已开启（${cadence}）`, null);
      return outcome;
    }

    case "schedule_warmup_disable": {
      const entry = findNodeState(requireString(args, "node_id"));
      const outcome = scheduleDisable(wave3Facts(entry));
      recordOperation("schedule_warmup_disable", entry, outcome.ok, "定时预热已停用", null);
      return outcome;
    }

    case "jobs_list": {
      const entry = findNodeState(requireString(args, "node_id"));
      const limit = typeof args["limit"] === "number" ? args["limit"] : null;
      return jobsListOutcome(wave3Facts(entry), limit);
    }

    case "jobs_resume": {
      const entry = findNodeState(requireString(args, "node_id"));
      return jobsResumeOutcome(wave3Facts(entry), requireString(args, "job_id"), args.offline === true);
    }

    case "wakeup_plan":
      return wakeupPlanOutcome(wave3Facts(findNodeState(requireString(args, "node_id"))), args.offline === true);
  }
}
