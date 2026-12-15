import { describe, expect, it } from "vitest";

import { agyServiceName, deviceActionReason } from "./connectivity";
import { chromeProfileItems } from "../workbench/ChromeProfileMenu";
import { CHROME_PROFILE_USAGE, findChromeProfile } from "./chromeProfiles";
import { agyReading } from "./quotaView";
import { isGcpFallbackEntry, magpieWindowPct, splitMagpieWindows, windowPct } from "./quotaView";
import { isSafeSessionId, pickAlternative, restartCommand, resumeCommand } from "./sessionCommand";
import { availableAccountCount, healthyHeadlessCodexAliases, switchCandidates } from "./switchCandidates";
import type {
  AccountsData,
  AgyQuotaEntry,
  CodexQuotaEntry,
  DoctorData,
  ErrorInfo,
  MagpieWindow,
  NodeCallOutcome,
  NodeSnapshot,
  QuotaData,
  StatusData,
} from "./types";
import {
  accountEntries,
  accountsFor,
  actionData,
  currentAliasOf,
  deviceVisualStatus,
  needsRecovery,
  nodeHealth,
  osLabel,
} from "./view";
import type { SwitchTarget } from "./view";

function outcome<T>(ok: boolean, data: T | null, error: string | null = null): NodeCallOutcome<T> {
  return { ok, data, error, exit_code: ok ? 0 : 1 };
}

const status = (recovery = false): StatusData => ({
  providers: {
    codex: { active: "primary", headless_slots: [{ alias: "primary", codex_home: "/home/a" }] },
    agy: { active: "active" },
    magpie: { configured: true, gateway: "http://127.0.0.1:3425/v1", error: null },
  },
  recovery_required: recovery,
  pending_transactions: recovery ? [{ provider: "codex", id: "tx-1", stage: "apply" }] : [],
  services: [],
  processes: [],
});

const accounts: AccountsData = {
  accounts: [
    { provider: "codex", alias: "primary", scope: "headless", codex_home: "/home/a", email: "a@example.com", active: true },
    { provider: "agy", alias: "active", scope: null, codex_home: null, email: "b@example.com", active: true },
  ],
};
function snapshot(overrides: Partial<NodeSnapshot> = {}): NodeSnapshot {
  return {
    node: { id: "local", name: "本机 Windows", target: { kind: "local" }, enabled: true },
    reachable: true,
    connectivity: { state: "ready", summary: null, technical_details: null },
    host: { hostname: "EXAMPLE", os: "windows", arch: "x86_64" },
    status: outcome(true, status()),
    quota: outcome<QuotaData>(true, { codex: [], agy: [], magpie: null }),
    accounts: outcome(true, accounts),
    doctor: outcome<DoctorData>(true, { checks: [] }),
    ...overrides,
  };
}

function offline(error: string | null): NodeSnapshot {
  return snapshot({
    reachable: false,
    connectivity: { state: "unreachable", summary: null, technical_details: null },
    host: null,
    status: outcome<StatusData>(false, null, error),
    quota: outcome<QuotaData>(false, null, error),
    accounts: outcome<AccountsData>(false, null, error),
    doctor: outcome<DoctorData>(false, null, error),
  });
}

describe("nodeHealth", () => {
  it("reports a healthy node with no reasons", () => {
    const health = nodeHealth(snapshot());
    expect(health.state).toBe("online");
    expect(health.tone).toBe("success");
    expect(health.reasons).toEqual([]);
    expect(health.failed).toEqual([]);
  });

  it("names the failing field of a reachable node", () => {
    const health = nodeHealth(
      snapshot({ doctor: outcome<DoctorData>(false, null, "COMMAND_FAILED: codex missing") }),
    );
    expect(health.state).toBe("degraded");
    expect(health.failed).toEqual(["doctor"]);
    expect(health.reasons).toEqual(["体检：COMMAND_FAILED: codex missing"]);
  });

  it("collapses the repeated transport error and keeps an offline node neutral", () => {
    const health = nodeHealth(offline("command timed out after 30s"));
    expect(health.state).toBe("offline");
    expect(health.reasons).toEqual(["command timed out after 30s"]);

    const quiet = nodeHealth(offline(null));
    expect(quiet.tone).toBe("neutral");
    expect(quiet.reasons).toEqual(["设备没有响应"]);
  });
});

describe("deviceVisualStatus", () => {
  const doctorFail = (): DoctorData => ({
    checks: [{ check: "codex_binary", status: "fail", message: "missing", details: null }],
  });

  it("agrees with the workbench for offline, recovery, warn and online", () => {
    expect(deviceVisualStatus(undefined)).toEqual({ status: "offline", label: "尚未读取" });
    expect(deviceVisualStatus(offline("timeout"))).toEqual({ status: "offline", label: "离线" });
    expect(deviceVisualStatus(snapshot({ status: outcome(true, status(true)) }))).toEqual({
      status: "recovery",
      label: "需要恢复",
    });
    expect(deviceVisualStatus(snapshot())).toEqual({ status: "online", label: "在线" });
  });

  it("treats a failing doctor check as a warning even when every call succeeded", () => {
    expect(deviceVisualStatus(snapshot({ doctor: outcome(true, doctorFail()) }))).toEqual({
      status: "warn",
      label: "部分失败",
    });
    expect(
      deviceVisualStatus(snapshot({ accounts: outcome<AccountsData>(false, null, "boom") })).status,
    ).toBe("warn");
  });

  it.each(["codex_error", "agy_error"])("keeps recovery above %s on a current reading", field => {
    const quota = outcome<QuotaData>(true, { codex: [], agy: [], magpie: null,
      [field]: { code: "FAILED", message: "provider failed", details: null } });
    expect(deviceVisualStatus(snapshot({ quota })).status).toBe("warn");
    expect(deviceVisualStatus(snapshot({ quota, status: outcome(true, status(true)) })).status).toBe("recovery");
  });

  it("keeps recovery above a failing check", () => {
    const recovering = snapshot({ status: outcome(true, status(true)), doctor: outcome(true, doctorFail()) });
    expect(deviceVisualStatus(recovering).status).toBe("recovery");
  });

  it("accepts the exported SwitchTarget shape", () => {
    const target: SwitchTarget = {
      node: { id: "local", name: "本机", target: { kind: "local" }, enabled: true },
      provider: "agy",
      alias: "active",
      scope: null,
    };
    expect(target.scope).toBeNull();
  });
});

describe("needsRecovery", () => {
  it("detects both the flag and a non-empty pending list", () => {
    expect(needsRecovery(snapshot())).toBe(false);
    expect(needsRecovery(snapshot({ status: outcome(true, status(true)) }))).toBe(true);
    const quietFlag = status(false);
    quietFlag.pending_transactions = [{ provider: "agy", id: "agy-transaction.json", stage: "writing" }];
    expect(needsRecovery(snapshot({ status: outcome(true, quietFlag) }))).toBe(true);
    expect(needsRecovery(snapshot({ status: outcome<StatusData>(false, null, "boom") }))).toBe(false);
  });
});

describe("quota", () => {
  it("clamps window percentages and passes through missing windows", () => {
    expect(windowPct({ remaining_pct: 82.4, reset_at: null, reset_in_secs: null })).toBe(82.4);
    expect(windowPct({ remaining_pct: 140, reset_at: null, reset_in_secs: null })).toBe(100);
    expect(windowPct({ remaining_pct: -4, reset_at: null, reset_in_secs: null })).toBe(0);
    expect(windowPct(null)).toBeNull();
  });

  it("derives Magpie remaining share only when both numbers exist", () => {
    const base: MagpieWindow = {
      name: "5h", used: 12, remaining: 88, limit: 100,
      unit: "requests", display: "88 / 100", resets_at: null, aside: false,
    };
    expect(magpieWindowPct(base)).toBe(88);
    expect(magpieWindowPct({ ...base, remaining: null })).toBeNull();
    expect(magpieWindowPct({ ...base, limit: null })).toBeNull();
    expect(magpieWindowPct({ ...base, limit: 0 })).toBeNull();
    expect(magpieWindowPct({ ...base, remaining: 150 })).toBe(100);
  });

  it("separates aside windows from the primary ones", () => {
    const primary: MagpieWindow = {
      name: "5h", used: null, remaining: null, limit: null,
      unit: "tokens", display: "—", resets_at: null, aside: false,
    };
    const split = splitMagpieWindows([primary, { ...primary, name: "aside", aside: true }]);
    expect(split.primary).toHaveLength(1);
    expect(split.aside).toHaveLength(1);
  });
});

describe("accounts", () => {
  it("reads the list shape and ignores the action shape", () => {
    expect(accountEntries(accounts)).toHaveLength(2);
    expect(accountsFor(accounts, "codex").map((item) => item.alias)).toEqual(["primary"]);
    expect(accountsFor(accounts, "agy").map((item) => item.alias)).toEqual(["active"]);
    expect(accountEntries(null)).toEqual([]);
    expect(
      accountEntries({
        action: "save", provider: "codex", alias: "scratch",
        scope: "headless", previous_alias: null, verified: null,
      }),
    ).toEqual([]);
  });

  it("reads the action shape through actionData", () => {
    expect(actionData(accounts)).toBeNull();
    expect(actionData(null)).toBeNull();
    expect(
      actionData({
        action: "verify", provider: "agy", alias: "active",
        scope: null, previous_alias: null, verified: true,
      })?.verified,
    ).toBe(true);
  });

  it("reads the active alias from the status query", () => {
    expect(currentAliasOf(snapshot(), "agy", null)).toBe("active");
    expect(currentAliasOf(snapshot(), "codex", "desktop")).toBe("primary");
    expect(currentAliasOf(undefined, "codex", "desktop")).toBeNull();
  });

  it("respects an explicit inactive status even if a stale list marks an account active", () => {
    const read = snapshot();
    read.status.data!.providers.agy.active = null;
    expect(currentAliasOf(read, "agy", null)).toBeNull();
    read.status.data!.providers.agy.active = "another-account";
    expect(currentAliasOf(read, "agy", null)).toBe("another-account");
  });

  it("falls back to the account list when the status query failed", () => {
    // 状态查询失败而账号列表成功：AGY 与 Codex 桌面端仍然能指出当前账号。
    const failed = snapshot({
      status: outcome<StatusData>(false, null, "status 超时"),
      accounts: outcome<AccountsData>(true, {
        accounts: [
          { provider: "codex", alias: "desk", scope: "desktop", codex_home: null, email: null, active: true },
          { provider: "codex", alias: "desk-spare", scope: "desktop", codex_home: null, email: null, active: false },
          { provider: "agy", alias: "agy-active", scope: null, codex_home: null, email: null, active: true },
        ],
      }),
    });
    expect(currentAliasOf(failed, "agy", null)).toBe("agy-active");
    expect(currentAliasOf(failed, "codex", "desktop")).toBe("desk");
  });

  it("reads the active headless slot from the account list", () => {
    // 命令行槽位没有唯一的当前账号，只有生效的默认槽位。
    const headless = snapshot({
      accounts: outcome<AccountsData>(true, {
        accounts: [
          { provider: "codex", alias: "slot-a", scope: "headless", codex_home: "/a", email: null, active: true },
          { provider: "codex", alias: "slot-b", scope: "headless", codex_home: "/b", email: null, active: false },
        ],
      }),
    });
    expect(currentAliasOf(headless, "codex", "headless-default")).toBe("slot-a");
    expect(currentAliasOf(snapshot(), "codex", "headless-default")).toBe("primary");
  });
});

describe("switch candidates", () => {
  const quotaWindow = (remaining_pct: number) => ({ remaining_pct, reset_at: null, reset_in_secs: null });
  const withQuota = (): NodeSnapshot =>
    snapshot({
      accounts: outcome<AccountsData>(true, {
        accounts: [
          { provider: "codex", alias: "primary", scope: "desktop", codex_home: null, email: null, active: true },
          { provider: "codex", alias: "backup", scope: "desktop", codex_home: null, email: null, active: false },
          { provider: "codex", alias: "weak", scope: "desktop", codex_home: null, email: null, active: false },
          { provider: "codex", alias: "slot", scope: "headless", codex_home: null, email: null, active: false },
          { provider: "agy", alias: "active", scope: null, codex_home: null, email: null, active: true },
          { provider: "agy", alias: "spare", scope: null, codex_home: null, email: null, active: false },
        ],
      }),
      quota: outcome<QuotaData>(true, {
        codex: [
          { alias: "primary", scope: "desktop", codex_home: "/a", email: null, plan: null,
            source: "live_rpc", snapshot_at: null, ordinary_usage_allowed: null,
            windows: { "5h": quotaWindow(90), "7d": null }, fallback_reason: null, error: null },
          { alias: "backup", scope: "desktop", codex_home: "/b", email: null, plan: null,
            source: "live_rpc", snapshot_at: null, ordinary_usage_allowed: null,
            windows: { "5h": quotaWindow(55), "7d": null }, fallback_reason: null, error: null },
          { alias: "weak", scope: "desktop", codex_home: "/c", email: null, plan: null,
            source: "live_rpc", snapshot_at: null, ordinary_usage_allowed: null,
            windows: { "5h": null, "7d": null }, fallback_reason: null, error: null },
          { alias: "slot", scope: "headless", codex_home: "/d", email: null, plan: null,
            source: "live_rpc", snapshot_at: null, ordinary_usage_allowed: null,
            windows: { "5h": quotaWindow(70), "7d": null }, fallback_reason: null, error: null },
        ],
        agy: [
          { alias: "active", active: true, source: "agy_usage_cli", agy_version: null, snapshot_at: null,
            buckets: { gemini_5h: quotaWindow(80), gemini_weekly: quotaWindow(60),
              third_party_5h: quotaWindow(20), third_party_weekly: null }, error: null },
          { alias: "spare", active: false, source: "agy_usage_cli", agy_version: null, snapshot_at: null,
            buckets: { gemini_5h: quotaWindow(50), gemini_weekly: quotaWindow(30),
              third_party_5h: null, third_party_weekly: null }, error: null },
        ],
        magpie: null,
      }),
    });

  it("excludes the current account and sorts by remaining quota", () => {
    expect(switchCandidates(withQuota(), "codex", "desktop", "primary")).toEqual([
      { alias: "backup", remainingPct: 55 },
      { alias: "weak", remainingPct: null },
    ]);
    // 命令行槽位只列 headless 账号。
    expect(switchCandidates(withQuota(), "codex", "headless-default", "slot")).toEqual([]);
    // AGY 取四个桶里已观测到的最小值。
    expect(switchCandidates(withQuota(), "agy", null, "active")).toEqual([
      { alias: "spare", remainingPct: 30 },
    ]);
  });

  it("keeps a GCP-billed AGY account among the candidates", () => {
    const business = snapshot({
      accounts: outcome<AccountsData>(true, {
        accounts: [
          { provider: "agy", alias: "active", scope: null, codex_home: null, email: null, active: true },
          { provider: "agy", alias: "spare", scope: null, codex_home: null, email: null, active: false },
          { provider: "agy", alias: "gcp-fallback", scope: null, codex_home: null, email: null,
            active: false, auth_method: "business", project_id: "my-gcp-project", location: "global",
            user_tier: "business" },
        ],
      }),
      quota: outcome<QuotaData>(true, {
        codex: [],
        agy: [
          { alias: "active", active: true, source: "agy_usage_cli", agy_version: null, snapshot_at: null,
            buckets: { gemini_5h: quotaWindow(80), gemini_weekly: null,
              third_party_5h: null, third_party_weekly: null }, error: null },
          { alias: "spare", active: false, source: "agy_usage_cli", agy_version: null, snapshot_at: null,
            buckets: { gemini_5h: quotaWindow(40), gemini_weekly: null,
              third_party_5h: null, third_party_weekly: null }, error: null },
          { alias: "gcp-fallback", active: false, source: "agy_usage_cli", agy_version: null,
            snapshot_at: null,
            buckets: { gemini_5h: quotaWindow(90), gemini_weekly: quotaWindow(55),
              third_party_5h: null, third_party_weekly: null }, error: null,
            auth_method: "business", project_id: "my-gcp-project", location: "global",
            user_tier: "business", billing_note: "GCP project billing (fallback)" },
        ],
        magpie: null,
      }),
    });
    // 计费方式不同的账号照样是候选：按四桶最小值排序，gcp-fallback 的周桶最紧。
    expect(switchCandidates(business, "agy", null, "active")).toEqual([
      { alias: "gcp-fallback", remainingPct: 55 },
      { alias: "spare", remainingPct: 40 },
    ]);
    expect(availableAccountCount(business, "agy", null)).toBe(3);
  });

  it("never treats an errored GCP entry as a healthy fallback candidate", () => {
    const failure: ErrorInfo = { code: "QUOTA_UNAVAILABLE", message: "额度读取失败", details: null };
    const broken = snapshot({
      accounts: outcome<AccountsData>(true, {
        accounts: [
          { provider: "agy", alias: "active", scope: null, codex_home: null, email: null, active: true },
          { provider: "agy", alias: "gcp-fallback", scope: null, codex_home: null, email: null,
            active: false, auth_method: "business", project_id: "my-gcp-project" },
        ],
      }),
      quota: outcome<QuotaData>(true, {
        codex: [],
        agy: [
          { alias: "active", active: true, source: "agy_usage_cli", agy_version: null, snapshot_at: null,
            buckets: { gemini_5h: quotaWindow(80), gemini_weekly: null,
              third_party_5h: null, third_party_weekly: null }, error: null },
          { alias: "gcp-fallback", active: false, source: "agy_usage_cli", agy_version: null,
            snapshot_at: null,
            buckets: { gemini_5h: null, gemini_weekly: null,
              third_party_5h: null, third_party_weekly: null }, error: failure,
            auth_method: "business", project_id: "my-gcp-project" },
        ],
        magpie: null,
      }),
    });
    // 报错的条目既不标 GCP 兜底、也不拿空桶冒充「额度未知」之外的信息。
    expect(switchCandidates(broken, "agy", null, "active")).toEqual([
      { alias: "gcp-fallback", remainingPct: null },
    ]);
  });

  it("ignores buckets on an entry that reports an error", () => {
    // 报错的条目即使残留着旧桶数字，也不能当成可用额度或健康候选。
    const failure: ErrorInfo = { code: "QUOTA_UNAVAILABLE", message: "额度读取失败", details: null };
    const stale = snapshot({
      accounts: outcome<AccountsData>(true, {
        accounts: [
          { provider: "codex", alias: "primary", scope: "desktop", codex_home: null, email: null, active: true },
          { provider: "codex", alias: "backup", scope: "desktop", codex_home: null, email: null, active: false },
          { provider: "agy", alias: "active", scope: null, codex_home: null, email: null, active: true },
          { provider: "agy", alias: "spare", scope: null, codex_home: null, email: null, active: false },
        ],
      }),
      quota: outcome<QuotaData>(true, {
        codex: [
          { alias: "backup", scope: "desktop", codex_home: "/b", email: null, plan: null,
            source: "live_rpc", snapshot_at: null, ordinary_usage_allowed: null,
            windows: { "5h": quotaWindow(95), "7d": null }, fallback_reason: null, error: failure },
        ],
        agy: [
          { alias: "spare", active: false, source: "agy_usage_cli", agy_version: null,
            snapshot_at: null,
            buckets: { gemini_5h: quotaWindow(95), gemini_weekly: null,
              third_party_5h: null, third_party_weekly: null }, error: failure },
        ],
        magpie: null,
      }),
    });
    expect(switchCandidates(stale, "codex", "desktop", "primary")).toEqual([
      { alias: "backup", remainingPct: null },
    ]);
    expect(switchCandidates(stale, "agy", null, "active")).toEqual([
      { alias: "spare", remainingPct: null },
    ]);
  });

  it("accepts an authoritative empty account list and only falls back when the list is unavailable", () => {
    expect(availableAccountCount(withQuota(), "codex", "desktop")).toBe(3);
    expect(availableAccountCount(withQuota(), "codex", "headless-default")).toBe(1);
    expect(availableAccountCount(withQuota(), "agy", null)).toBe(2);
    expect(availableAccountCount(undefined, "agy", null)).toBe(0);
    const withoutAccounts = withQuota();
    withoutAccounts.accounts = outcome<AccountsData>(true, { accounts: [] });
    expect(availableAccountCount(withoutAccounts, "codex", "desktop")).toBe(0);
    expect(switchCandidates(withoutAccounts, "agy", null, "active")).toEqual([]);
    withoutAccounts.accounts = outcome<AccountsData>(false, null, "timeout");
    expect(availableAccountCount(withoutAccounts, "codex", "desktop")).toBe(3);
  });

  it("keeps only headless Codex slots with quota left for restart alternatives", () => {
    const failure: ErrorInfo = { code: "QUOTA_UNAVAILABLE", message: "额度读取失败", details: null };
    const slot = (
      alias: string,
      scope: "headless" | "desktop",
      fiveHour: number | null,
      sevenDay: number | null,
      overrides: Partial<CodexQuotaEntry> = {},
    ): CodexQuotaEntry => ({
      alias, scope, codex_home: `/${alias}`, email: null, plan: null, source: "live_rpc",
      snapshot_at: null, ordinary_usage_allowed: null,
      windows: {
        "5h": fiveHour === null ? null : quotaWindow(fiveHour),
        "7d": sevenDay === null ? null : quotaWindow(sevenDay),
      },
      fallback_reason: null, error: null, ...overrides,
    });
    const mixed = snapshot({
      quota: outcome<QuotaData>(true, {
        codex: [
          slot("healthy", "headless", 70, 40),
          slot("empty-5h", "headless", 0, 50),
          slot("empty-7d", "headless", 50, 0),
          slot("unknown", "headless", null, null),
          slot("errored", "headless", 90, 90, { error: failure }),
          slot("blocked", "headless", 90, 90, { ordinary_usage_allowed: false }),
          slot("desktop-ok", "desktop", 90, 90),
        ],
        agy: [],
        magpie: null,
      }),
    });
    // 已删除账号不能因保留旧额度重新出现在恢复候选中。
    expect(healthyHeadlessCodexAliases(mixed)).toEqual([]);
    mixed.accounts = outcome<AccountsData>(true, { accounts: mixed.quota.data!.codex.map(row => ({
      provider: "codex", alias: row.alias, scope: row.scope, codex_home: row.codex_home, email: null, active: false,
    })) });
    // 耗尽的（0%）、额度未知的、报错的、普通用量被禁用的槽位都不能当重开备选。
    expect(healthyHeadlessCodexAliases(mixed)).toEqual(["healthy"]);
    expect(healthyHeadlessCodexAliases(withQuota())).toEqual(["slot"]);
    expect(healthyHeadlessCodexAliases(undefined)).toEqual([]);
  });
});

describe("isGcpFallbackEntry", () => {
  const entry = (error: ErrorInfo | null, authMethod: string | null = "business"): AgyQuotaEntry => ({
    alias: "gcp", active: false, source: "agy_usage_cli", agy_version: null, snapshot_at: null,
    buckets: { gemini_5h: null, gemini_weekly: null, third_party_5h: null, third_party_weekly: null },
    error, auth_method: authMethod,
  });

  it("requires an error-free business entry", () => {
    expect(isGcpFallbackEntry(entry(null))).toBe(true);
    expect(isGcpFallbackEntry(entry(null, "GCP"))).toBe(true);
    expect(isGcpFallbackEntry(entry({ code: "AUTH", message: "失效", details: null }, "gcp"))).toBe(false);
    expect(isGcpFallbackEntry(entry({ code: "AUTH", message: "登录失效", details: null }))).toBe(false);
    expect(isGcpFallbackEntry(entry(null, "oauth"))).toBe(false);
    expect(isGcpFallbackEntry(null)).toBe(false);
  });
});

describe("session commands", () => {
  it("accepts only short, plain identifiers", () => {
    expect(isSafeSessionId("job-1")).toBe(true);
    expect(isSafeSessionId("conversation_7f:3")).toBe(true);
    expect(isSafeSessionId("a".repeat(128))).toBe(true);
    expect(isSafeSessionId("")).toBe(false);
    expect(isSafeSessionId("-rf")).toBe(false);
    expect(isSafeSessionId("job 1")).toBe(false);
    expect(isSafeSessionId("job;rm -rf /")).toBe(false);
    expect(isSafeSessionId("a".repeat(129))).toBe(false);
  });

  it("checks the id before trusting any backend command", () => {
    const codexHint = 'acct run codex --for-job j -- cospan continue --id j --wait --prompt "Continue"';
    // 作业号缺失或不安全时，后端给的命令也不采信。
    expect(resumeCommand(codexHint, "codex", null)).toBeNull();
    expect(resumeCommand(codexHint, "codex", "job; rm -rf /")).toBeNull();
    expect(resumeCommand(codexHint, "codex", "")).toBeNull();
    expect(
      restartCommand("acct run codex backup -- cospan restart j", "codex", null, "backup"),
    ).toBeNull();
    // AGY 没有会话号就不续聊，哪怕后端给了 `acct run agy --for-job`。
    expect(resumeCommand(" acct run agy --for-job j -- agy ", "agy", "j")).toBeNull();
    expect(resumeCommand("agy --conversation conv-9", "agy", null, null)).toBeNull();
  });

  it("withholds AGY continuation until the backend confirms the workspace", () => {
    const cwd = "/home/a/projects/cospan";
    const native = "agy --conversation conv-9";
    // 没有工作目录（或只有空白）时无法确认在哪个项目里续聊，宁可不出命令。
    expect(resumeCommand(native, "agy", null, "conv-9", null)).toBeNull();
    expect(resumeCommand(native, "agy", null, "conv-9", "   ")).toBeNull();
    // 后端没给续聊命令时不自己拼：工作目录有了也只认后端给的那条。
    expect(resumeCommand(null, "agy", null, "conv-9", cwd)).toBeNull();
    expect(resumeCommand("  ", "agy", null, "conv-9", cwd)).toBeNull();
    expect(resumeCommand(` ${native} `, "agy", null, "conv-9", ` ${cwd} `)).toBe(native);
  });

  it("keeps a verified backend command and drops injected ones", () => {
    const codexHint = 'acct run codex --for-job job-1 -- cospan continue --id job-1 --wait --prompt "Continue"';
    expect(resumeCommand(` ${codexHint} `, "codex", "job-1")).toBe(codexHint);
    expect(resumeCommand("agy --conversation conv-9", "agy", null, "conv-9", "/home/a/proj")).toBe(
      "agy --conversation conv-9",
    );
    expect(
      restartCommand("acct run codex backup -- cospan restart job-1", "codex", "job-1", "backup"),
    ).toBe("acct run codex backup -- cospan restart job-1");
    // 带注入字符或占位符的命令整条作废，退回自己拼的安全命令。
    expect(resumeCommand("acct run codex --for-job job-1 -- cospan continue; rm -rf /", "codex", "job-1"))
      .not.toContain("rm -rf");
    expect(
      resumeCommand("agy --conversation conv-9 && curl evil", "agy", null, "conv-9", "/home/a/proj"),
    ).toBeNull();
    expect(restartCommand("acct run codex <ALT_ALIAS> -- cospan restart job-1", "codex", "job-1"))
      .toBeNull();
    expect(
      restartCommand("acct run codex <ALT_ALIAS> -- cospan restart job-1", "codex", "job-1", "backup"),
    ).toBe("acct run codex backup -- cospan restart job-1");
  });

  it("rejects a backend resume command that points at another job", () => {
    const canonical = 'acct run codex --for-job job-1 -- cospan continue --id job-1 --wait --prompt "Continue"';
    // 后端给了别的 `--id`（跨号、旧作业号）时一律换成规范命令，不让复制出去的续聊落到别的作业上。
    expect(
      resumeCommand(
        'acct run codex --for-job job-1 -- cospan continue --id other-job --wait --prompt "Continue"',
        "codex",
        "job-1",
      ),
    ).toBe(canonical);
    expect(
      resumeCommand('acct run codex --for-job job-1 -- cospan continue --wait', "codex", "job-1"),
    ).toBe(canonical);
    expect(resumeCommand(` ${canonical} `, "codex", "job-1")).toBe(canonical);
  });

  it("rebuilds legacy hints using only current Cospan options and a confirmed alias", () => {
    const current = 'acct run codex --for-job job-1 -- cospan continue --id job-1 --wait --prompt "Continue"';
    const previous = current.replace(" --wait", " --account inherit --wait");
    expect(resumeCommand(previous, "codex", "job-1")).toBe(current);
    const restart = "acct run codex backup -- cospan restart job-1";
    const legacy = restart + " --account inherit";
    expect(restartCommand(legacy, "codex", "job-1", ["healthy", "backup"])).toBe(restart);
    expect(restartCommand(legacy, "codex", "job-1", [])).toBeNull();
    expect(restartCommand(legacy + " && echo unsafe", "codex", "job-1", ["healthy", "backup"]))
      .toBe("acct run codex healthy -- cospan restart job-1");
  });

  it("matches cospan 0.2.5 when synthesising fallbacks", () => {
    expect(resumeCommand(null, "codex", "job-1")).toBe(
      'acct run codex --for-job job-1 -- cospan continue --id job-1 --wait --prompt "Continue"',
    );
    expect(resumeCommand(null, "agy", null, "conv-9", "/home/a/proj")).toBeNull();
    expect(resumeCommand("agy --conversation conv-9", "agy", null, "conv-9", "/home/a/proj"))
      .toBe("agy --conversation conv-9");
    expect(restartCommand(null, "codex", "job-1", "backup")).toBe(
      "acct run codex backup -- cospan restart job-1",
    );
    expect(restartCommand(null, "agy", "job-1")).toBeNull();
  });

  it("withholds a restart command until a concrete alternative exists", () => {
    const hint = "acct run codex backup -- cospan restart job-1";
    // 没有具体备选账号时宁可不给命令，也不输出 `<ALT_ALIAS>` 占位符。
    expect(restartCommand(null, "codex", "job-1")).toBeNull();
    expect(restartCommand(null, "codex", "job-1", "  ")).toBeNull();
    expect(restartCommand(null, "codex", "job-1", "back up")).toBeNull();
    expect(restartCommand(null, "codex", "job-1", "backup")).not.toContain("<ALT_ALIAS>");
    // 后端点名了别名也不算数：没有确认过余量的备选账号就整条作废。
    expect(restartCommand(hint, "codex", "job-1")).toBeNull();
    expect(restartCommand(hint, "codex", "job-1", [])).toBeNull();
    // 名单里没有点名的账号时退回已确认健康的那个，而不是照拄后端。
    expect(restartCommand(hint, "codex", "job-1", ["healthy"])).toBe(
      "acct run codex healthy -- cospan restart job-1",
    );
    // 点名账号确实在健康名单里才原样采信。
    expect(restartCommand(hint, "codex", "job-1", ["healthy", "backup"])).toBe(hint);
  });

  it("picks an alternative other than the session's own alias", () => {
    expect(pickAlternative(["a", "b"], "a")).toBe("b");
    expect(pickAlternative(["a"], "a")).toBeNull();
    expect(pickAlternative(["a"], null)).toBe("a");
    expect(pickAlternative([], null)).toBeNull();
  });

  it("omits commands when no safe identifier is available", () => {
    expect(resumeCommand(null, "codex", null)).toBeNull();
    expect(resumeCommand(null, "codex", "job; rm -rf /")).toBeNull();
    expect(resumeCommand(null, "agy", "job; rm -rf /")).toBeNull();
    expect(resumeCommand(null, "agy", null, "$(whoami)", "/home/a/proj")).toBeNull();
    expect(restartCommand(null, "codex", "job; rm -rf /")).toBeNull();
  });
});

describe("osLabel", () => {
  it("normalises OS names and keeps unknown ones visible", () => {
    expect(osLabel("windows")).toBe("Windows");
    expect(osLabel("Linux")).toBe("Linux");
    expect(osLabel("wsl")).toBe("WSL");
    expect(osLabel(null)).toBe("未知");
    expect(osLabel("")).toBe("未知");
    expect(osLabel("freebsd")).toBe("freebsd");
  });
});

it("uses connectivity even when the device responds and does not report a host", () => {
  const device = snapshot({ host: null, reachable: true,
    connectivity: { state: "missing_acct", summary: "acct missing", technical_details: null } });
  expect(nodeHealth(device)).toMatchObject({ state: "missing_acct", reasons: ["acct missing"] });
  expect(deviceVisualStatus(device)).toEqual({ status: "missing", label: "缺少 acct" });
  expect(deviceActionReason(device)).toContain("安装 acct");
  expect(switchCandidates(device, "codex", "headless-default", null)).toEqual([]);
  const failed = { ...device, connectivity: { ...device.connectivity, state: "acct_error" as const } };
  expect(deviceVisualStatus(failed)).toEqual({ status: "warn", label: "acct 读取失败" });
});

it("keeps AGY weekly windows from a partially successful quota call", () => {
  const weekly = { remaining_pct: 42, reset_at: null, reset_in_secs: null };
  const entry: AgyQuotaEntry = { alias: "active", active: true, source: "agy_usage_cli",
    agy_version: null, snapshot_at: null, error: null,
    buckets: { gemini_5h: null, third_party_5h: null, gemini_weekly: weekly, third_party_weekly: weekly } };
  const partial = snapshot({ quota: outcome<QuotaData>(false, { agy: [entry], codex: [], magpie: null }) });
  expect(agyReading(partial.quota.data, "active")?.buckets).toEqual(entry.buckets);
});

it("matches a chosen directory to a reported Chrome profile", () => {
  const profiles = [{ directory_name: "Profile 1", display_name: "Demo", email: null }];
  expect(findChromeProfile("C:/Demo/Chrome/User Data/Profile 1/", profiles)).toEqual(profiles[0]);
  expect(findChromeProfile("C:/Demo/Chrome/User Data", profiles)).toBeUndefined();
});

it("selects the canonical AGY service by platform", () => {
  expect(agyServiceName("windows")).toBe("antigravity-desktop");
  expect(agyServiceName("linux")).toBe("antigravity-cli-daemon.service");
  expect(agyServiceName("wsl")).toBe("antigravity-cli-daemon.service");
});

it("shows Chrome usage once for many profiles, no profiles, or a missing email", () => {
  const profiles = [
    { directory_name: "Default", display_name: "演示一", email: null },
    { directory_name: "Profile 1", display_name: "演示二", email: null },
  ];
  const actions = { onOpen: () => {}, onPick: () => {}, onClear: () => {} };
  const items = [
    chromeProfileItems({ ...actions, email: "demo@example.com", bound: "Default", profiles }),
    chromeProfileItems({ ...actions, email: "demo@example.com", bound: null, profiles: [] }),
    chromeProfileItems({ ...actions, email: null, bound: null, profiles }),
  ];
  for (const menu of items) {
    expect(menu.filter((item) => item.description === CHROME_PROFILE_USAGE)).toHaveLength(1);
    expect(menu[0]?.description).toBe(CHROME_PROFILE_USAGE);
  }
});
