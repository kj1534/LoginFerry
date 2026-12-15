import { agyServiceName } from "../connectivity";
import type { ServiceAgyRequest, ServiceCodexRequest, ServiceData, SourceOwnerCandidate } from "../types";
import { failedOutcome, findNodeState, okOutcome, recordOperation, requireObject, verifyExpectedEndpoint } from "./runtime";

export function handleServices(command: string, args: Record<string, unknown>): unknown {
  switch (command) {
    case "service_agy": {
      const request = requireObject<ServiceAgyRequest>(args, "request");
      const entry = findNodeState(request.node_id);
      const name = agyServiceName(entry.host?.os);
      const before = entry.status.services.find((service) => service.name === name);
      if (request.action === "enable_linger") {
        // 真实环境跑 loginctl 再核验；演示只把结果落到状态上。
        entry.status.providers.agy.linger_enabled = true;
        recordOperation("service_agy", entry, true, "开启后台保活（Linger）", null);
        return okOutcome<ServiceData>({
          action: request.action,
          service: { name, running: before?.running ?? false },
          version: null,
          logs: [],
          details: { linger_enabled: true },
        });
      }
      const running = request.action === "stop" ? false
        : request.action === "start" || request.action === "restart" ? true : before?.running ?? false;
      if (before !== undefined) before.running = running;
      const data: ServiceData = {
        action: request.action,
        service: { name, running },
        version: "0.9.3",
        logs:
          request.action === "logs"
            ? ["[info] agy service ready", "[info] usage endpoint listening on 127.0.0.1"]
            : [],
      };
      recordOperation("service_agy", entry, true, `AGY 服务 ${request.action}`, null);
      return okOutcome(data);
    }

    case "service_codex": {
      const request = requireObject<ServiceCodexRequest>(args, "request");
      const entry = findNodeState(request.node_id);
      verifyExpectedEndpoint(entry, request.expected_endpoint);
      const codexPids = () =>
        entry.status.processes
          .filter((process) => process.name === "codex")
          .flatMap((process) => process.pids);
      const before = codexPids();
      if (request.action === "start") {
        entry.status.processes = [
          ...entry.status.processes.filter((process) => process.name !== "codex"),
          { name: "codex", running: true, pids: [4788] },
        ];
      } else if (request.action === "stop") {
        entry.status.processes = entry.status.processes.filter((process) => process.name !== "codex");
      } else if (request.action !== "status") {
        return failedOutcome<ServiceData>("Codex 服务只支持 status / start / stop");
      }
      const pids = codexPids();
      const sources: SourceOwnerCandidate[] = entry.accounts.accounts
        .filter((account, index, all) => account.provider === "codex" && all.findIndex(a => a.provider === "codex" && a.alias === account.alias) === index)
        .map((account) => ({
          owner: account.alias,
          alias: account.alias,
          email: account.email,
          local_projects: 2,
          remote_projects: 1,
        }));
      const data: ServiceData = {
        action: request.action,
        service: { name: "codex", running: pids.length > 0 },
        version: request.action === "status" ? "0.4.0" : null,
        logs: [],
        details:
          request.action === "stop" ? { pids, stopped_pids: before } : { pids, sources, json_state: { sources } },
      };
      recordOperation("service_codex", entry, true, `Codex 服务 ${request.action}`, null);
      return okOutcome(data);
    }
  }
}
