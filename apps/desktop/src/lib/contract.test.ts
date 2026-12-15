import { describe, expect, it } from "vitest";
import { demoInvoke } from "./demo";
import { isAccountsList, type DesktopPreferences, type NodeSnapshot, type NodeCallOutcome,
  type ScheduleWarmupData, type MagpieAnnotationsState, type WakeupPlanData } from "./types";
import { mergeOnline } from "../state/offlineCache";
import { mergePreferences } from "../state/preferences";
import { providerProblem } from "../ui/QuotaIssue";
import { sourceDetails } from "../switch/useSourceOwners";
import { matchingAnnotations } from "../overview/MagpieLedger";
import { findTargetCollision } from "../dialogs/NodeEditDialog";
import { menuPosition } from "../ui/menuPosition";
import { hasUsableQuotaReadings } from "../state/snapshotMerge";
import { deviceActionReason } from "./connectivity";

const local = () => demoInvoke<NodeSnapshot>("refresh_node", { node_id: "local" });
const failure = { code: "PARTIAL_FAILURE", message: "读取失败", details: null };
const prefs = () => demoInvoke<DesktopPreferences>("get_preferences");

describe("failure isolation and offline fallback", () => {
  it("retains only failed scopes and never mutates the live snapshot", async () => {
    const before = await local(), current = await local();
    current.quota.ok = false;
    const quota = current.quota.data!;
    quota.codex_error = failure;
    quota.codex = quota.codex.filter(entry => entry.scope === "desktop");
    quota.codex.find(entry => entry.alias === "primary")!.windows["5h"]!.remaining_pct = 9;
    const merged = mergeOnline({ snapshot: before, at: "older" }, current, "newer");
    expect(merged.at).toBe("older");
    expect(merged.snapshot.quota.data!.codex.filter(e => e.alias === "primary")).toHaveLength(2);
    expect(merged.snapshot.quota.data!.codex.find(e => e.scope === "desktop" && e.alias === "primary")!
      .windows["5h"]!.remaining_pct).toBe(9);
    expect(quota.codex.some(entry => entry.scope === "headless")).toBe(false);
    expect(providerProblem(current, "codex")).toBe(failure.message);
    expect(providerProblem(current, "agy")).toBeNull();
  });

  it("drops deleted slots even during an AGY failure", async () => {
    const before = await local(), current = await local();
    current.quota.data!.agy_error = failure;
    current.quota.data!.agy = [];
    current.quota.ok = false;
    const data = current.accounts.data!;
    if (isAccountsList(data)) data.accounts = data.accounts.filter(a => a.alias !== "spare");
    const merged = mergeOnline({ snapshot: before, at: "old" }, current, "now");
    expect(merged.snapshot.quota.data!.agy.map(a => a.alias)).toEqual(["active", "gcp-fallback"]);
    expect(providerProblem(current, "agy")).toBe(failure.message);
    expect(deviceActionReason({ ...current, refreshError: "timeout" })).toContain("刷新");
  });

  it("attributes a partial result to the failing provider and names the affected scope and alias", async () => {
    const read = await local();
    const data = read.quota.data!;
    read.quota.ok = false;
    data.codex = [];
    data.agy[0]!.error = { code: "CREDENTIAL_INVALID", message: "expired", details: null };
    expect(providerProblem(read, "agy")).toContain("当前登录 需重新登录");
    expect(providerProblem(read, "codex")).toBeNull();
    data.agy[0]!.error = null;
    data.magpie!.error = failure;
    expect(providerProblem(read, "codex")).toBeNull();
    expect(providerProblem(read, "agy")).toBeNull();
    const other = await local();
    other.quota.data!.codex[0]!.error = { code: "TIMEOUT", message: "test", details: null };
    expect(providerProblem(other, "codex")).toContain("隔离槽 primary 查询超时");
  });

  it("accepts gateway-only readings and rejects an error-only empty result", async () => {
    const data = await local();
    data.quota.data = { codex: [], agy: [], magpie: null, magpie_gateways: data.quota.data!.magpie_gateways! };
    expect(hasUsableQuotaReadings(data)).toBe(true);
    data.quota.data.magpie_gateways = [];
    data.quota.data.codex_error = failure;
    expect(hasUsableQuotaReadings(data)).toBe(false);
  });
});

describe("settings conflict protection", () => {
  it("merges concurrent bindings and retains changes to unrelated preferences", async () => {
    const base = await prefs();
    const first = mergePreferences({ ...base, release_repo: "demo/repo" }, base,
      { ...base, chrome_profile_overrides: { "A@example.test": "A" } });
    const second = mergePreferences(first, base, { ...base, chrome_profile_overrides: { "b@example.test": "B" } });
    expect(second.chrome_profile_overrides).toEqual({ "a@example.test": "A", "b@example.test": "B" });
    expect(second.release_repo).toBe("demo/repo");
    expect(mergePreferences(second, first, base).chrome_profile_overrides).toEqual({ "b@example.test": "B" });
  });

  it("rejects stale file saves while keeping the old document intact", async () => {
    const old = await prefs();
    const original = await demoInvoke<MagpieAnnotationsState>("get_magpie_annotations");
    try {
      await demoInvoke("update_preferences", { preferences: { ...old, magpie_annotations_path: "second.toml" } });
      await expect(demoInvoke("save_magpie_annotations",
        { request: { text: "", expected_path: original.path } })).rejects.toThrow("路径已更改");
      expect(await demoInvoke("get_magpie_annotations")).toMatchObject({ path: "second.toml", exists: false });
    } finally { await demoInvoke("update_preferences", { preferences: old }); }
    expect(await demoInvoke("get_magpie_annotations")).toEqual(original);
  });

  it("compares connection targets, not only device IDs", () => {
    const node = { id: "another", name: "demo", target: { kind: "ssh" as const, host: "demo" }, enabled: true };
    expect(findTargetCollision([node], { kind: "ssh", host: "DEMO" }, "editing")).toBe(node);
    expect(findTargetCollision([node], node.target, node.id)).toBeUndefined();
  });
});

it("uses JSON sources and warnings only when requested", () => {
  const data = { sources: [{ owner: "sqlite" }], json_state: { sources: [{ owner: "json" }], warnings: ["partial"] } };
  expect(sourceDetails(data, "json")).toMatchObject({ sources: [{ owner: "json" }], incomplete: true });
  expect(sourceDetails(data, "")).toMatchObject({ sources: [{ owner: "sqlite" }], incomplete: false });
});

it("does not attach annotations to a provider by ambiguous substring", async () => {
  const magpie = (await local()).quota.data!.magpie!;
  const quota = magpie.quotas[0];
  expect(matchingAnnotations(quota, [{ ...magpie.annotations[0], model: "AI" }])).toEqual([]);
  expect(matchingAnnotations(quota, [{ ...magpie.annotations[0], model: quota.name }])).toHaveLength(1);
});

it("keeps historical snapshots immutable and renames a single scoped slot", async () => {
  const before = await local();
  const request = { node_id: "local", provider: "codex", old_alias: "primary", new_alias: "renamed", scope: "headless" };
  await demoInvoke("account_rename", { request });
  const after = await local();
  expect(before.status.data!.providers.codex.headless_slots[0].alias).toBe("primary");
  expect(after.status.data!.providers.codex.headless_slots[0].alias).toBe("renamed");
  expect(after.status.data!.providers.codex.active).toBe("primary");
  expect(after.quota.data!.codex.find(item => item.scope === "headless")!.alias).toBe("renamed");
});

it("imports based on source path and simulates offline planning", async () => {
  const request = { node_id: "local", provider: "codex", alias: "new", path: "C:\\Users\\demo\\.codex-accounts\\new\\auth.json" };
  expect(await demoInvoke("account_import", { request })).toMatchObject({ data: { scope: "headless" } });
  const result = await demoInvoke<NodeCallOutcome<WakeupPlanData>>("wakeup_plan", { node_id: "local", offline: true });
  expect(result.data!.accounts.every(a => a.provider === "codex")).toBe(true);
  const bad = await demoInvoke<NodeCallOutcome<ScheduleWarmupData>>("schedule_warmup_enable", {
    request: { node_id: "local", cron: "bad", interval_mins: null, aliases: [], all: true },
  });
  expect(bad).toMatchObject({ ok: false, exit_code: 2 });
});

it("fits overflowing menus on both axes and caps long menus", () => {
  const box = menuPosition({ left: 10, right: 36, top: 590, bottom: 618 }, 300, 990, 960, 640, "end");
  expect(box).toEqual({ left: 8, top: 8, maxHeight: 578 });
  expect(menuPosition({ left: 930, right: 958, top: 5, bottom: 30 }, 300, 200, 960, 640, "start"))
    .toEqual({ left: 652, top: 34, maxHeight: 598 });
});
