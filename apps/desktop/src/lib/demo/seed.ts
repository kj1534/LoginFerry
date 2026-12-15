import type { ManagedNode } from "../types";
import { DEMO_ANNOTATIONS_PATH, DEMO_ANNOTATIONS_TOML, DEMO_SHARED_GATEWAY, DEMO_SHARED_GATEWAY_NAME, iso } from "./fixtures";
import type { DemoNodeState, DemoState } from "./fixtures";
import { nodeState } from "./node";

function demoNodes(): ManagedNode[] {
  return [
    {
      id: "local",
      name: "本机 Windows",
      target: { kind: "local" },
      acct_bin: "C:\\Users\\demo\\.local\\bin\\acct.exe",
      os_hint: "windows",
      enabled: true,
    },
    {
      id: "wsl:Ubuntu",
      name: "Ubuntu（WSL）",
      target: { kind: "wsl", distribution: "Ubuntu", user: "demo" },
      os_hint: "linux",
      enabled: true,
      group: "开发",
    },
    {
      id: "ssh:office-linux",
      name: "office-linux",
      target: { kind: "ssh", host: "office-linux", user: "demo" },
      os_hint: "linux",
      enabled: true,
      group: "办公",
    },
    {
      id: "ssh:lab-win",
      name: "lab-win",
      target: { kind: "ssh", host: "lab-win" },
      os_hint: "windows",
      enabled: false,
      group: "实验",
    },
  ];
}

function createState(): DemoState {
  const nodes = demoNodes();
  const nodeStates = new Map<string, DemoNodeState>([
    [
      "local",
      nodeState(
        nodes[0]!,
        { hostname: "demo-host", os: "windows", arch: "x86_64" },
        {
          codexAliases: ["primary", "secondary"],
          agyAliases: ["active", "spare"],
          headlessRoot: "C:/Users/demo/.codex-accounts",
          codexRunning: true,
          gcpFallback: true,
        },
      ),
    ],
    [
      "wsl:Ubuntu",
      nodeState(
        nodes[1]!,
        { hostname: "demo-wsl", os: "linux", arch: "x86_64" },
        {
          codexAliases: ["work"],
          agyAliases: ["active"],
          headlessRoot: "/home/demo/.codex-accounts",
          // 与另一台设备共享同一个非回环网关，用来演示按唯一网关合并展示。
          magpieGateway: { url: DEMO_SHARED_GATEWAY, name: DEMO_SHARED_GATEWAY_NAME },
          // 两个 Provider 各留一条未完成事务，便于演示按 Provider 恢复。
          pending: [
            { provider: "codex", id: "codex-transaction-1.json", stage: "apply" },
            { provider: "agy", id: "agy-transaction.json", stage: "writing" },
          ],
        },
      ),
    ],
    [
      "ssh:office-linux",
      nodeState(
        nodes[2]!,
        { hostname: "office-linux", os: "linux", arch: "x86_64" },
        {
          reachable: false,
          codexAliases: ["primary"],
          agyAliases: ["active"],
          headlessRoot: "/home/demo/.codex-accounts",
        },
      ),
    ],
    [
      "ssh:lab-win",
      nodeState(
        nodes[3]!,
        { hostname: "lab-win", os: "windows", arch: "x86_64" },
        {
          codexAliases: ["primary"],
          agyAliases: ["active"],
          headlessRoot: "C:/Users/lab/.codex-accounts",
        },
      ),
    ],
  ]);
  return {
    nodes,
    nodeStates,
    preferences: {
      local_acct_bin: "C:\\Users\\demo\\.local\\bin\\acct.exe",
      magpie_annotations_path: null,
      default_quota_timeout_secs: 120,
      offline_codex_fallback: false,
      chrome_profile_overrides: {},
      release_repo: null,
    },
    operations: [
      {
        id: "demo-1",
        at: iso(-3600),
        action: "switch_codex",
        node_id: "local",
        node_name: "本机 Windows",
        dry_run: false,
        ok: true,
        summary: "切换 Codex 到 primary（headless-default）",
        detail: null,
      },
      {
        id: "demo-2",
        at: iso(-1800),
        action: "warmup_codex",
        node_id: "wsl:Ubuntu",
        node_name: "Ubuntu（WSL）",
        dry_run: false,
        ok: true,
        summary: "预热 Codex 账号：work",
        detail: null,
      },
    ],
    annotationsByPath: new Map([[DEMO_ANNOTATIONS_PATH, DEMO_ANNOTATIONS_TOML]]),
    installedAcct: new Set<string>(),
  };
}

export const state = createState();
