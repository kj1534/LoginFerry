import { agyServiceName } from "../connectivity";
import { demoSessions, gcpFallbackAccount, gcpFallbackQuota } from "../demoWave3";
import type { AccountsListData, AgyQuotaEntry, DoctorData, HostInfo, ManagedNode, PendingTransaction, QuotaData, StatusData } from "../types";
import { DEMO_ACCOUNT_EMAIL, DEMO_AGY_EMAIL, DEMO_MAGPIE_GATEWAY, DEMO_MAGPIE_GATEWAY_NAME, codexEntry, demoConnectivity, iso, quotaWindow } from "./fixtures";
import type { DemoNodeState } from "./fixtures";
import { demoGateway } from "./gateway";

export function nodeState(
  node: ManagedNode,
  host: HostInfo,
  options: {
    reachable?: boolean;
    codexAliases: string[];
    agyAliases: string[];
    headlessRoot: string;
    /** 演示用的未完成事务；存在时该节点需要先恢复。 */
    pending?: PendingTransaction[];
    /** 该节点配置的 Magpie 网关；缺省用本机回环网关。 */
    magpieGateway?: { url: string; name: string };
    /** 演示用的桌面端 Codex 进程：有就显示为运行中。 */
    codexRunning?: boolean;
    /** 额外挂一个 GCP 计费兜底的 AGY 账号，用来预览企业版计费信息。 */
    gcpFallback?: boolean;
  },
): DemoNodeState {
  const reachable = options.reachable ?? true;
  const gateway = options.magpieGateway ?? {
    url: DEMO_MAGPIE_GATEWAY,
    name: DEMO_MAGPIE_GATEWAY_NAME,
  };
  const activeCodex = options.codexAliases[0];
  const activeAgy = options.agyAliases[0];
  const pending = options.pending ?? [];
  const codexEntries = [
    codexEntry(
      activeCodex ?? "primary",
      "headless",
      `${options.headlessRoot}/primary`,
      [82.4, 64.1],
      "live_rpc",
    ),
    codexEntry(
      "desktop",
      "desktop",
      options.headlessRoot.replace(/\/\.codex-accounts$/, "/.codex"),
      [47.5, 31.8],
      "live_http",
    ),
  ];
  codexEntries.push(codexEntry("primary", "desktop", codexEntries[1]!.codex_home, [63, 49], "live_rpc"));
  for (const alias of options.codexAliases.slice(1)) {
    codexEntries.push(codexEntry(alias, "headless", options.headlessRoot + "/" + alias, [43, 91], "rollout_cache"));
  }
  const status: StatusData = {
    cli_version: "0.2.0",
    providers: {
      codex: {
        active: "primary",
        headless_slots: options.codexAliases.map((alias) => ({
          alias,
          codex_home: `${options.headlessRoot}/${alias}`,
        })),
      },
      agy: {
        active: activeAgy ?? null,
        // 只有 Linux / WSL 会报这个字段：演示里默认没开，好在界面上看到「后台未保活」。
        linger_enabled: host.os === "windows" ? null : false,
      },
      magpie: {
        configured: true,
        gateway: gateway.url,
        error: null,
        gateways: [{ url: gateway.url, name: gateway.name }],
      },
    },
    recovery_required: pending.length > 0,
    pending_transactions: [...pending],
    services: [{ name: agyServiceName(host.os), running: true }],
    processes: [
      { name: "language_server", running: true, pids: [4210] },
      ...(options.codexRunning ? [{ name: "codex", running: true, pids: [4788] }] : []),
    ],
    // 演示状态保留旧端可选字段，用于验证界面不主动展示会话。
    active_sessions: demoSessions({
      node_id: node.id,
      connectivity: demoConnectivity(reachable ? "ready" : "unreachable"),
      os: host.os,
      codex_aliases: options.codexAliases,
      agy_aliases: options.agyAliases,
      headless_root: options.headlessRoot,
    }),
  };
  const accounts: AccountsListData = {
    accounts: [
      ...options.codexAliases.map((alias) => ({
        provider: "codex" as const,
        alias,
        scope: "headless" as const,
        codex_home: `${options.headlessRoot}/${alias}`,
        email: `${alias}@example.com`,
        active: alias === activeCodex,
      })),
      {
        provider: "codex",
        alias: "desktop",
        scope: "desktop",
        codex_home: options.headlessRoot.replace(/\/\.codex-accounts$/, "/.codex"),
        email: "desktop@example.com",
        active: false,
      },
      { provider: "codex", alias: "primary", scope: "desktop", active: true,
        codex_home: codexEntries[1]!.codex_home, email: DEMO_ACCOUNT_EMAIL },
      ...options.agyAliases.map((alias) => ({
        provider: "agy" as const,
        alias,
        scope: null,
        codex_home: null,
        email: alias === activeAgy ? DEMO_AGY_EMAIL : `${alias}@example.com`,
        active: alias === activeAgy,
      })),
      ...(options.gcpFallback ? [gcpFallbackAccount()] : []),
    ],
  };
  const agyEntries: AgyQuotaEntry[] = [...options.agyAliases.map((alias) => {
    const active = alias === activeAgy;
    return {
      alias,
      active,
      source: "agy_usage_cli" as const,
      agy_version: "0.9.3",
      snapshot_at: iso(-240),
      // 当前账号同时给出 Gemini 与第三方模型两组桶，便于预览 4 桶布局。
      buckets: {
        gemini_5h: quotaWindow(71.2, 4200),
        gemini_weekly: quotaWindow(58.9, 2 * 86400),
        third_party_5h: active ? quotaWindow(36.4, 5400) : null,
        third_party_weekly: active ? quotaWindow(52.8, 3 * 86400) : null,
      },
      error: null,
    };
  }), ...(options.gcpFallback ? [gcpFallbackQuota()] : [])];
  const magpie = demoGateway(gateway);
  const quota: QuotaData = {
    codex: codexEntries,
    agy: agyEntries,
    magpie,
    magpie_gateways: [magpie],
  };
  const doctor: DoctorData = {
    checks: [
      { check: "codex_binary", status: "pass", message: "codex 已安装", details: null },
      { check: "agy_binary", status: "pass", message: "agy 已安装", details: null },
      {
        check: "pending_transactions",
        status: "pass",
        message: "没有未完成事务",
        details: null,
      },
      {
        check: "pi_magpie_config",
        status: "pass",
        message: DEMO_MAGPIE_GATEWAY,
        details: null,
      },
    ],
  };
  const offlineError = "command timed out after 30s";
  return {
    node,
    host: reachable ? host : null,
    reachable,
    error: reachable ? null : offlineError,
    status,
    quota,
    accounts,
    doctor,
    headless_root: options.headlessRoot,
  };
}
