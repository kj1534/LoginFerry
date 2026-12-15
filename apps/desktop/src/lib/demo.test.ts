import { describe, expect, it } from "vitest";

import { demoInvoke, setDemoPickCancelled } from "./demo";
import type {
  AccountsData,
  ChromeOpenResult,
  DiscoveryCandidate,
  FleetSnapshot,
  InstallAcctResult,
  JobResumePlan,
  JobsListData,
  MagpieAnnotationsState,
  ManagedNode,
  NodeCallOutcome,
  NodeSnapshot,
  OperationRecord,
  ProbeCandidateResult,
  UpsertNodeResult,
  RecoverData,
  ScheduleWarmupData,
  ServiceData,
  SourceOwnerCandidate,
  SwitchData,
  WakeupPlanData,
  WarmupData,
} from "./types";
import { isAccountsList } from "./types";

const firstNode = (): Promise<ManagedNode[]> => demoInvoke<ManagedNode[]>("list_nodes");

function accountsOf(snapshot: NodeSnapshot) {
  const data = snapshot.accounts.data;
  return data && isAccountsList(data) ? data.accounts : [];
}

describe("demo adapter", () => {
  it("serves four typical nodes and a fleet snapshot for the enabled ones", async () => {
    const nodes = await firstNode();
    expect(nodes).toHaveLength(4);
    expect(nodes.map((node) => node.id)).toEqual([
      "local",
      "wsl:Ubuntu",
      "ssh:office-linux",
      "ssh:lab-win",
    ]);

    const fleet = await demoInvoke<FleetSnapshot>("fleet_refresh");
    expect(fleet.nodes).toHaveLength(3);
    expect(fleet.summary.total_nodes).toBe(3);
    expect(fleet.summary.online_nodes).toBe(2);
    expect(fleet.summary.codex_slots_count).toBeGreaterThan(0);
    const offline = fleet.nodes.find((node) => node.node.id === "ssh:office-linux");
    expect(offline?.reachable).toBe(false);
    expect(offline?.status.ok).toBe(false);
  });

  it("refreshes a single node and keeps quota windows aligned with the protocol", async () => {
    const snapshot = await demoInvoke<NodeSnapshot>("refresh_node", { node_id: "local" });
    expect(snapshot.reachable).toBe(true);
    const codex = snapshot.quota.data?.codex[0];
    expect(codex?.windows["5h"]?.remaining_pct).toBeGreaterThan(0);
    expect(codex?.windows["7d"]?.reset_in_secs).toBeGreaterThan(0);
  });

  it("mutates state on switch, warmup, account and service operations", async () => {
    const switched = await demoInvoke<NodeCallOutcome<SwitchData>>("switch_codex", {
      request: {
        node_id: "local",
        alias: "secondary",
        scope: "headless-default",
        source_owner: null,
        state_backend: "sqlite",
        dry_run: false,
      },
    });
    expect(switched.ok).toBe(true);
    expect(switched.data?.target_alias).toBe("secondary");

    const snapshot = await demoInvoke<NodeSnapshot>("refresh_node", { node_id: "local" });
    expect(snapshot.status.data?.providers.codex.active).toBe("primary");
    expect(accountsOf(snapshot).find(a => a.scope === "headless" && a.active)?.alias).toBe("secondary");

    const warmup = await demoInvoke<NodeCallOutcome<WarmupData>>("warmup_codex", {
      request: { node_id: "local", aliases: [], all: true },
    });
    expect(warmup.data?.results.length).toBeGreaterThan(0);

    const saved = await demoInvoke<NodeCallOutcome<AccountsData>>("account_save", {
      request: { node_id: "local", provider: "codex", alias: "scratch", scope: "headless" },
    });
    expect(saved.ok).toBe(true);

    const renamed = await demoInvoke<NodeCallOutcome<AccountsData>>("account_rename", {
      request: {
        node_id: "local",
        provider: "codex",
        old_alias: "scratch",
        new_alias: "scratch-2",
      },
    });
    expect(renamed.ok).toBe(true);
    const renamedData = renamed.data;
    expect(renamedData && !isAccountsList(renamedData) ? renamedData.alias : null).toBe("scratch-2");

    const removed = await demoInvoke<NodeCallOutcome<AccountsData>>("account_remove", {
      request: { node_id: "local", provider: "codex", alias: "scratch-2" },
    });
    expect(removed.ok).toBe(true);

    const service = await demoInvoke<NodeCallOutcome<ServiceData>>("service_agy", {
      request: { node_id: "local", action: "logs", lines: 50 },
    });
    expect(service.ok).toBe(true);

    const operations = await demoInvoke<OperationRecord[]>("list_operations");
    expect(operations[0]?.action).toBe("service_agy");
    expect(operations.length).toBeLessThanOrEqual(200);
  });

  it("keeps a dry run side-effect free and leaves the other provider alone", async () => {
    const before = await demoInvoke<NodeSnapshot>("refresh_node", { node_id: "local" });
    const codexActive = before.status.data?.providers.codex.active;
    const agyActive = before.status.data?.providers.agy.active;

    const codexPreview = await demoInvoke<NodeCallOutcome<SwitchData>>("switch_codex", {
      request: {
        node_id: "local",
        alias: "primary",
        scope: "desktop",
        source_owner: null,
        state_backend: "sqlite",
        dry_run: true,
      },
    });
    expect(codexPreview.ok).toBe(true);
    expect(codexPreview.data?.dry_run).toBe(true);

    const agyPreview = await demoInvoke<NodeCallOutcome<SwitchData>>("switch_agy", {
      request: { node_id: "local", alias: "spare", force_stop_external: false, dry_run: true },
    });
    expect(agyPreview.ok).toBe(true);

    const afterPreview = await demoInvoke<NodeSnapshot>("refresh_node", { node_id: "local" });
    expect(afterPreview.status.data?.providers.codex.active).toBe(codexActive);
    expect(afterPreview.status.data?.providers.agy.active).toBe(agyActive);

    await demoInvoke<NodeCallOutcome<SwitchData>>("switch_codex", {
      request: {
        node_id: "local",
        alias: "primary",
        scope: "headless-default",
        source_owner: null,
        state_backend: null,
        dry_run: false,
      },
    });

    const afterSwitch = await demoInvoke<NodeSnapshot>("refresh_node", { node_id: "local" });
    expect(afterSwitch.status.data?.providers.codex.active).toBe("primary");
    expect(afterSwitch.status.data?.providers.agy.active).toBe(agyActive);
    expect(
      accountsOf(afterSwitch)
        .filter((account) => account.provider === "agy" && account.active)
        .map((account) => account.alias),
    ).toEqual([agyActive]);
  });

  it("clears only the requested provider's pending transactions", async () => {
    const before = await demoInvoke<NodeSnapshot>("refresh_node", { node_id: "wsl:Ubuntu" });
    expect(before.status.data?.recovery_required).toBe(true);
    expect(
      before.status.data?.pending_transactions.map((transaction) => transaction.provider).sort(),
    ).toEqual(["agy", "codex"]);

    const codex = await demoInvoke<NodeCallOutcome<RecoverData>>("recover_node", {
      node_id: "wsl:Ubuntu",
      provider: "codex",
    });
    expect(codex.ok).toBe(true);
    expect(codex.data?.provider).toBe("codex");
    expect(codex.data?.recovered).toBe(true);

    const middle = await demoInvoke<NodeSnapshot>("refresh_node", { node_id: "wsl:Ubuntu" });
    expect(middle.status.data?.pending_transactions.map((transaction) => transaction.provider)).toEqual([
      "agy",
    ]);
    expect(middle.status.data?.recovery_required).toBe(true);

    const agy = await demoInvoke<NodeCallOutcome<RecoverData>>("recover_node", {
      node_id: "wsl:Ubuntu",
      provider: "agy",
    });
    expect(agy.data?.recovered).toBe(true);

    const after = await demoInvoke<NodeSnapshot>("refresh_node", { node_id: "wsl:Ubuntu" });
    expect(after.status.data?.pending_transactions).toEqual([]);
    expect(after.status.data?.recovery_required).toBe(false);

    const nothing = await demoInvoke<NodeCallOutcome<RecoverData>>("recover_node", {
      node_id: "wsl:Ubuntu",
      provider: null,
    });
    expect(nothing.ok).toBe(true);
    expect(nothing.data?.recovered).toBe(false);
    expect(nothing.data?.status).toBe("clear");
  });

  it("targets one side of a duplicated alias when a scope is given", async () => {
    for (const scope of ["headless", "desktop"] as const) {
      const saved = await demoInvoke<NodeCallOutcome<AccountsData>>("account_save", {
        request: { node_id: "local", provider: "codex", alias: "dup", scope },
      });
      expect(saved.ok).toBe(true);
    }

    const removed = await demoInvoke<NodeCallOutcome<AccountsData>>("account_remove", {
      request: { node_id: "local", provider: "codex", alias: "dup", scope: "desktop" },
    });
    expect(removed.ok).toBe(true);

    const snapshot = await demoInvoke<NodeSnapshot>("refresh_node", { node_id: "local" });
    expect(
      accountsOf(snapshot)
        .filter((account) => account.alias === "dup")
        .map((account) => account.scope),
    ).toEqual(["headless"]);

    const missing = await demoInvoke<NodeCallOutcome<AccountsData>>("account_remove", {
      request: { node_id: "local", provider: "codex", alias: "dup", scope: "desktop" },
    });
    expect(missing.ok).toBe(false);

    const cleanup = await demoInvoke<NodeCallOutcome<AccountsData>>("account_remove", {
      request: { node_id: "local", provider: "codex", alias: "dup", scope: "headless" },
    });
    expect(cleanup.ok).toBe(true);
  });

  it("imports only reachable candidates and dedupes by node id", async () => {
    const candidates = await demoInvoke<DiscoveryCandidate[]>("discover_nodes");
    const probed = await demoInvoke<ProbeCandidateResult[]>("probe_nodes", { candidates });
    expect(probed).toHaveLength(candidates.length);

    const imported = await demoInvoke<ManagedNode[]>("import_discovered_nodes", {
      candidates: probed,
    });
    expect(imported.map((node) => node.id)).toEqual([
      "local",
      "wsl:Ubuntu",
      "ssh:office-linux",
      "ssh:lab-win",
    ]);
  });

  it("installs acct on a probed device and reuses the returned probe", async () => {
    const candidate: DiscoveryCandidate = {
      id: "ssh:fresh",
      name: "fresh",
      target: { kind: "ssh", host: "fresh" },
    };
    const before = await demoInvoke<ProbeCandidateResult[]>("probe_nodes", {
      candidates: [candidate],
    });
    expect(before[0]?.acct_available).toBe(false);
    expect(before[0]?.connectivity?.state).toBe("missing_acct");
    expect(before[0]?.arch).toBe("x86_64");

    const installed = await demoInvoke<InstallAcctResult>("install_remote_acct", {
      request: { candidate, os: "linux", arch: "x86_64", repo: null, tag: null },
    });
    expect(installed.probe.acct_available).toBe(true);
    expect(installed.probe.connectivity?.state).toBe("ready");
    expect(installed.asset).toContain("linux");
    expect(installed.sha256).toHaveLength(64);

    // 装完再探一次，同一台设备已经能用。
    const after = await demoInvoke<ProbeCandidateResult[]>("probe_nodes", {
      candidates: [candidate],
    });
    expect(after[0]?.acct_available).toBe(true);
    const operations = await demoInvoke<OperationRecord[]>("list_operations");
    expect(operations[0]?.action).toBe("install_acct");
    expect(operations[0]?.node_id).toBe("ssh:fresh");
  });

  it("starts and stops the desktop Codex service", async () => {
    const stop = await demoInvoke<NodeCallOutcome<ServiceData>>("service_codex", {
      request: { node_id: "local", action: "stop" },
    });
    expect(stop.ok).toBe(true);
    expect(stop.data?.service.running).toBe(false);

    const status = await demoInvoke<NodeCallOutcome<ServiceData>>("service_codex", {
      request: { node_id: "local", action: "status" },
    });
    const idle = status.data?.details as { pids: number[]; sources: SourceOwnerCandidate[] };
    expect(idle.pids).toEqual([]);
    expect(idle.sources.length).toBeGreaterThan(0);
    expect(idle.sources[0]?.owner).toBe("primary");

    const start = await demoInvoke<NodeCallOutcome<ServiceData>>("service_codex", {
      request: { node_id: "local", action: "start" },
    });
    expect(start.data?.service.running).toBe(true);
    expect((start.data?.details as { pids: number[] }).pids.length).toBeGreaterThan(0);

    const snapshot = await demoInvoke<NodeSnapshot>("refresh_node", { node_id: "local" });
    expect(
      snapshot.status.data?.processes.some(
        (process) => process.name === "codex" && process.pids.length > 0,
      ),
    ).toBe(true);
    const operations = await demoInvoke<OperationRecord[]>("list_operations");
    expect(operations[0]?.action).toBe("service_codex");

    const rejected = await demoInvoke<NodeCallOutcome<ServiceData>>("service_codex", {
      request: { node_id: "local", action: "logs" },
    });
    expect(rejected.ok).toBe(false);
  });

  it("turns linger on through the AGY service action", async () => {
    const before = await demoInvoke<NodeSnapshot>("refresh_node", { node_id: "wsl:Ubuntu" });
    expect(before.status.data?.providers.agy.linger_enabled).toBe(false);

    const enabled = await demoInvoke<NodeCallOutcome<ServiceData>>("service_agy", {
      request: { node_id: "wsl:Ubuntu", action: "enable_linger", lines: null },
    });
    expect(enabled.ok).toBe(true);
    expect(enabled.data?.details).toMatchObject({ linger_enabled: true });

    const after = await demoInvoke<NodeSnapshot>("refresh_node", { node_id: "wsl:Ubuntu" });
    expect(after.status.data?.providers.agy.linger_enabled).toBe(true);
    const operations = await demoInvoke<OperationRecord[]>("list_operations");
    expect(operations[0]?.action).toBe("service_agy");
    expect(operations[0]?.summary).toContain("保活");

    // Windows 没有这个概念，不报这个字段。
    const windows = await demoInvoke<NodeSnapshot>("refresh_node", { node_id: "local" });
    expect(windows.status.data?.providers.agy.linger_enabled).toBeNull();
  });

  it("round-trips the release repo preference and verifies a slot", async () => {
    const preferences = await demoInvoke<Record<string, unknown>>("get_preferences");
    expect(preferences["release_repo"]).toBeNull();
    const updated = await demoInvoke<Record<string, unknown>>("update_preferences", {
      preferences: { ...preferences, release_repo: "demo/acct" },
    });
    expect(updated["release_repo"]).toBe("demo/acct");

    const verified = await demoInvoke<NodeCallOutcome<AccountsData>>("account_verify", {
      request: { node_id: "local", provider: "codex", alias: "primary", scope: "headless" },
    });
    expect(verified.ok).toBe(true);
    const data = verified.data;
    expect(data && !isAccountsList(data) ? data.verified : null).toBe(true);
  });

  it("uses the same missing-acct classification for manual and scanned devices", async () => {
    const candidate = { id: "ssh:new-lab", name: "演示 Linux", target: { kind: "ssh", host: "new-lab" } } as const;
    const [probe] = await demoInvoke<ProbeCandidateResult[]>("probe_nodes", { candidates: [candidate] });
    const result = await demoInvoke<UpsertNodeResult>("upsert_node", { node: { ...candidate, enabled: true } });
    expect(result.snapshot).toBeNull();
    expect(result.rejected_probe?.connectivity).toEqual(probe?.connectivity);
    expect(result.rejected_probe?.connectivity?.state).toBe("missing_acct");
    expect((await firstNode()).some(node => node.id === candidate.id)).toBe(false);
    const forged = { ...probe, ok: true, acct_available: true };
    await demoInvoke("import_discovered_nodes", { candidates: [forged] });
    expect((await firstNode()).some(node => node.id === candidate.id)).toBe(false);
    await expect(demoInvoke("install_remote_acct", { request: { candidate, os: "linux", arch: "unsupported" } }))
      .rejects.toMatchObject({ code: "release_asset_unavailable", technical_details: { http_status: null } });
    expect((await firstNode()).some(node => node.id === candidate.id)).toBe(false);
  });

  it("round-trips preferences, node CRUD and magpie annotations", async () => {
    const nodes = await firstNode();
    const added = await demoInvoke<UpsertNodeResult>("upsert_node", {
      node: { id: "ssh:extra", acct_bin: "/home/demo/.local/bin/acct", name: "extra", target: { kind: "ssh", host: "extra" }, enabled: true },
    });
    expect(added.nodes).toHaveLength(nodes.length + 1);
    expect(added.snapshot).toBeNull();
    const savedNode = added.nodes.find(n => n.id === "ssh:extra");
    expect(savedNode?.enabled).toBe(true);
    const disabled = await demoInvoke<UpsertNodeResult>("upsert_node", {
      node: { ...savedNode, enabled: false },
    });
    expect(disabled.snapshot).toBeNull();
    const deleted = await demoInvoke<ManagedNode[]>("delete_node", { node_id: "ssh:extra" });
    expect(deleted).toHaveLength(nodes.length);

    const preferences = await demoInvoke<Record<string, unknown>>("get_preferences");
    expect(preferences["default_quota_timeout_secs"]).toBe(120);
    expect(preferences["offline_codex_fallback"]).toBe(false);
    const updated = await demoInvoke<Record<string, unknown>>("update_preferences", {
      preferences: { ...preferences, offline_codex_fallback: false },
    });
    expect(updated["offline_codex_fallback"]).toBe(false);

    const annotations = await demoInvoke<MagpieAnnotationsState>("get_magpie_annotations");
    expect(annotations.annotations).toHaveLength(2);
    // 非法 TOML 与真实 IPC 一样以错误拒绝，且不覆盖现有文件。
    await expect(
      demoInvoke("save_magpie_annotations", {
        request: { text: "[[annotations]]\nmodel = \"x\"\n" },
      }),
    ).rejects.toThrow(/multiplier/);
    const unchanged = await demoInvoke<MagpieAnnotationsState>("get_magpie_annotations");
    expect(unchanged.text).toBe(annotations.text);
    expect(unchanged.annotations).toHaveLength(2);

    const saved = await demoInvoke<MagpieAnnotationsState>("save_magpie_annotations", {
      request: { text: "[[annotations]]\nmodel = \"gpt-5.2-codex\"\nmultiplier = \"2x\"\n" },
    });
    expect(saved.error).toBeNull();
    expect(saved.annotations).toEqual([
      { model: "gpt-5.2-codex", multiplier: "2x", promo_until: null, note: null, source: "annotated" },
    ]);
  });

  it("opens chrome profiles and reports unmatched accounts", async () => {
    const profiles = await demoInvoke<{ directory_name: string }[]>("list_chrome_profiles");
    expect(profiles.length).toBeGreaterThan(0);

    const opened = await demoInvoke<ChromeOpenResult>("open_in_chrome_profile", {
      request: { email: "primary@example.com" },
    });
    expect(opened.ok).toBe(true);

    const missing = await demoInvoke<ChromeOpenResult>("open_in_chrome_profile", {
      request: { email: "nobody@example.com" },
    });
    expect(missing.ok).toBe(false);
    expect(missing.error_code).toBe("profile_not_found");
  });

  it("answers the native path picker with a realistic path per kind", async () => {
    const file = await demoInvoke<string | null>("pick_filesystem_path", { kind: "file" });
    expect(file).toBe("C:\\Users\\demo\\.local\\bin\\acct.exe");

    const directory = await demoInvoke<string | null>("pick_filesystem_path", {
      kind: "directory",
      title: "选择 Chrome 配置目录",
      default_path: null,
    });
    expect(directory).toContain("Chrome");
    expect(directory).toContain("Profile 1");

    // 用户点取消：`null` 是正常结果，下一次选择恢复正常。
    setDemoPickCancelled(true);
    expect(await demoInvoke("pick_filesystem_path", { kind: "file" })).toBeNull();
    expect(await demoInvoke("pick_filesystem_path", { kind: "file" })).toBe(
      "C:\\Users\\demo\\.local\\bin\\acct.exe",
    );

    await expect(demoInvoke("pick_filesystem_path", { kind: "folder" })).rejects.toThrow(
      "路径类型",
    );
  });

  it("verifies the expected endpoint before switching", async () => {
    // 端点对得上：正常走预检。
    const matched = await demoInvoke<NodeCallOutcome<SwitchData>>("switch_codex", {
      request: {
        node_id: "ssh:lab-win",
        alias: "primary",
        scope: "headless-default",
        source_owner: null,
        state_backend: null,
        dry_run: true,
        expected_endpoint: "lab-win",
      },
    });
    expect(matched.ok).toBe(true);

    // 端点变了：与真实 IPC 一样直接拒绝，不返回计划。
    await expect(
      demoInvoke("switch_codex", {
        request: {
          node_id: "ssh:lab-win",
          alias: "primary",
          scope: "headless-default",
          source_owner: null,
          state_backend: null,
          dry_run: true,
          expected_endpoint: "wsl://other",
        },
      }),
    ).rejects.toThrow("连接目标已变更");
    await expect(
      demoInvoke("switch_agy", {
        request: {
          node_id: "wsl:Ubuntu",
          alias: "active",
          force_stop_external: false,
          dry_run: true,
          expected_endpoint: "demo@Ubuntu",
        },
      }),
    ).rejects.toThrow("连接目标已变更");
    // 省略端点时不做核对，行为与以前一致。
    const unchecked = await demoInvoke<NodeCallOutcome<SwitchData>>("switch_agy", {
      request: { node_id: "ssh:lab-win", alias: "active", force_stop_external: false, dry_run: true },
    });
    expect(unchecked.ok).toBe(true);
  });

  it("drops the rollback promise on dry runs and for AGY", async () => {
    const preview = await demoInvoke<NodeCallOutcome<SwitchData>>("switch_codex", {
      request: {
        node_id: "local",
        alias: "primary",
        scope: "desktop",
        source_owner: null,
        state_backend: "sqlite",
        dry_run: true,
      },
    });
    expect(preview.data?.rollback_available).toBe(false);

    const real = await demoInvoke<NodeCallOutcome<SwitchData>>("switch_codex", {
      request: {
        node_id: "local",
        alias: "primary",
        scope: "desktop",
        source_owner: null,
        state_backend: "sqlite",
        dry_run: false,
      },
    });
    expect(real.data?.rollback_available).toBe(true);

    const agy = await demoInvoke<NodeCallOutcome<SwitchData>>("switch_agy", {
      request: { node_id: "local", alias: "active", force_stop_external: false, dry_run: false },
    });
    expect(agy.data?.rollback_available).toBe(false);
  });

  it("records force_stop_external and keeps a partial warmup honest", async () => {
    const forced = await demoInvoke<NodeCallOutcome<SwitchData>>("switch_agy", {
      request: { node_id: "local", alias: "active", force_stop_external: true, dry_run: true },
    });
    expect(forced.ok).toBe(true);
    const operations = await demoInvoke<OperationRecord[]>("list_operations");
    expect(operations[0]?.action).toBe("switch_agy");
    // 预检没有真的停任何进程，只能写将来时。
    expect(operations[0]?.detail).toBe("将强制停止外部 AGY 进程");

    const applied = await demoInvoke<NodeCallOutcome<SwitchData>>("switch_agy", {
      request: { node_id: "local", alias: "active", force_stop_external: true, dry_run: false },
    });
    expect(applied.ok).toBe(true);
    const afterApply = await demoInvoke<OperationRecord[]>("list_operations");
    expect(afterApply[0]?.detail).toBe("已强制停止外部 AGY 进程");

    // 一个存在的账号 + 一个不存在的账号：整批仍返回，失败项带人话原因。
    const warmup = await demoInvoke<NodeCallOutcome<WarmupData>>("warmup_codex", {
      request: { node_id: "local", aliases: ["primary", "ghost"], all: false },
    });
    expect(warmup.ok).toBe(false);
    expect(warmup.exit_code).toBe(5);
    expect(warmup.error).toBe("PARTIAL_FAILURE: 部分账号预热失败");
    expect(warmup.data?.results).toHaveLength(2);
    expect(warmup.data?.results[0]?.error).toBeNull();
    expect(warmup.data?.results[1]?.error?.message).toContain("ghost");
    const after = await demoInvoke<OperationRecord[]>("list_operations");
    expect(after[0]?.ok).toBe(false);
    expect(after[0]?.summary).toContain("1 个没成功");

    // 全部命中时仍是成功批次，退出码 0。
    const clean = await demoInvoke<NodeCallOutcome<WarmupData>>("warmup_codex", {
      request: { node_id: "local", aliases: ["primary"], all: false },
    });
    expect(clean.ok).toBe(true);
    expect(clean.exit_code).toBe(0);
    expect(clean.error).toBeNull();

    // 全部失败时不再误报退出码 5，而落到底层失败码 2。
    const allFail = await demoInvoke<NodeCallOutcome<WarmupData>>("warmup_codex", {
      request: { node_id: "local", aliases: ["ghost-1", "ghost-2"], all: false },
    });
    expect(allFail.ok).toBe(false);
    expect(allFail.exit_code).toBe(2);
    expect(allFail.data?.results).toHaveLength(2);
  });

  it("honors the requested state backend and notes the source owner", async () => {
    const request = (extra: Record<string, unknown>) => ({
      request: {
        node_id: "local",
        alias: "primary",
        scope: "desktop",
        source_owner: null,
        state_backend: null,
        dry_run: true,
        ...extra,
      },
    });

    const json = await demoInvoke<NodeCallOutcome<SwitchData>>(
      "switch_codex",
      request({ state_backend: "json" }),
    );
    expect(json.data?.state_backend).toBe("json");

    const fallback = await demoInvoke<NodeCallOutcome<SwitchData>>("switch_codex", request({}));
    expect(fallback.data?.state_backend).toBe("sqlite");

    const headless = await demoInvoke<NodeCallOutcome<SwitchData>>(
      "switch_codex",
      request({ scope: "headless-default", state_backend: "json" }),
    );
    expect(headless.data?.state_backend).toBeNull();

    const owned = await demoInvoke<NodeCallOutcome<SwitchData>>(
      "switch_codex",
      request({ source_owner: "secondary" }),
    );
    expect(owned.data?.actions).toHaveLength(2);
    const ownedLog = await demoInvoke<OperationRecord[]>("list_operations");
    expect(ownedLog[0]?.detail).toContain("secondary");
    await demoInvoke<NodeCallOutcome<SwitchData>>("switch_codex", request({}));
    const plainLog = await demoInvoke<OperationRecord[]>("list_operations");
    expect(plainLog[0]?.detail).toBeNull();
  });

  it("fails recovery on an unreachable device instead of pretending", async () => {
    const failure = await demoInvoke<NodeCallOutcome<RecoverData>>("recover_node", {
      node_id: "ssh:office-linux",
      provider: "codex",
    });
    expect(failure.ok).toBe(false);
    expect(failure.error).toContain("timed out");
    const operations = await demoInvoke<OperationRecord[]>("list_operations");
    expect(operations[0]?.action).toBe("recover_node");
    expect(operations[0]?.ok).toBe(false);
  });

  it("serves rich AGY buckets and Magpie windows for the preview", async () => {
    const snapshot = await demoInvoke<NodeSnapshot>("refresh_node", { node_id: "local" });
    const agy = snapshot.quota.data?.agy ?? [];
    const active = agy.find((entry) => entry.active);
    expect(active?.buckets.gemini_5h?.remaining_pct).toBeGreaterThan(0);
    expect(active?.buckets.third_party_5h?.remaining_pct).toBeGreaterThan(0);
    expect(active?.buckets.third_party_weekly?.remaining_pct).toBeGreaterThan(0);
    expect(agy.filter((entry) => !entry.active).every((entry) => entry.buckets.third_party_5h === null)).toBe(
      true,
    );

    const magpie = snapshot.quota.data?.magpie;
    const windows = magpie?.quotas.flatMap((quota) => quota.windows) ?? [];
    expect(windows.some((window) => window.aside)).toBe(true);
    expect(windows.some((window) => !window.aside)).toBe(true);
    expect(magpie?.quotas.length).toBeGreaterThan(1);
    const models = new Set(magpie?.models ?? []);
    expect((magpie?.annotations ?? []).every((annotation) => models.has(annotation.model))).toBe(true);
  });

  it("keeps the scheduled warmup toggle per device across reads", async () => {
    const before = await demoInvoke<NodeCallOutcome<ScheduleWarmupData>>("schedule_warmup_status", {
      node_id: "local",
    });
    expect(before.ok).toBe(true);
    expect(before.data?.enabled).toBe(false);
    expect(before.data?.backend).toBeNull();

    const enabled = await demoInvoke<NodeCallOutcome<ScheduleWarmupData>>("schedule_warmup_enable", {
      request: { node_id: "local", interval_mins: 120, cron: null, aliases: [], all: true },
    });
    expect(enabled.ok).toBe(true);
    expect(enabled.data).toMatchObject({
      enabled: true, backend: "schtasks", interval_mins: 120, all: true,
    });
    expect(enabled.data?.next_run_at).not.toBeNull();

    // 开关状态按设备持久：再查一次必须回读刚才的开启结果，界面开关才不会自己弹回。
    const reread = await demoInvoke<NodeCallOutcome<ScheduleWarmupData>>("schedule_warmup_status", {
      node_id: "local",
    });
    expect(reread.data?.enabled).toBe(true);
    expect(reread.data?.next_run_at).toBe(enabled.data?.next_run_at);

    const disabled = await demoInvoke<NodeCallOutcome<ScheduleWarmupData>>("schedule_warmup_disable", {
      node_id: "local",
    });
    expect(disabled.data?.enabled).toBe(false);
    expect(disabled.data?.next_run_at).toBeNull();

    const operations = await demoInvoke<OperationRecord[]>("list_operations");
    expect(operations.slice(0, 2).map((record) => record.action)).toEqual([
      "schedule_warmup_disable",
      "schedule_warmup_enable",
    ]);

    // WSL 端预置一份已开启的定时任务，界面一打开就能看到开启态。
    const wsl = await demoInvoke<NodeCallOutcome<ScheduleWarmupData>>("schedule_warmup_status", {
      node_id: "wsl:Ubuntu",
    });
    expect(wsl.data).toMatchObject({ enabled: true, backend: "systemd_user" });
  });

  it("binds codex and agy jobs and computes resume plans", async () => {
    const jobs = await demoInvoke<NodeCallOutcome<JobsListData>>("jobs_list", {
      node_id: "local",
      limit: 6,
    });
    expect(jobs.ok).toBe(true);
    const bindings = jobs.data?.bindings ?? [];
    expect(bindings.map((binding) => binding.provider)).toEqual(["codex", "agy"]);
    expect(bindings[0]?.resume_command).toBe(
      'acct run codex --for-job codex-job-1 -- cospan continue --id codex-job-1 --wait --prompt "Continue"',
    );
    expect(bindings[0]?.restart_hint).toBeNull();
    expect(bindings[1]).toMatchObject({ resume_command: null, restart_hint: null });

    // limit 只截断条数，不改变绑定内容。
    const limited = await demoInvoke<NodeCallOutcome<JobsListData>>("jobs_list", {
      node_id: "local",
      limit: 1,
    });
    expect(limited.data?.bindings).toHaveLength(1);

    const plan = await demoInvoke<NodeCallOutcome<WakeupPlanData>>("wakeup_plan", {
      node_id: "local",
    });
    expect(plan.data?.jobs).toHaveLength(2);
    const codex = plan.data?.jobs.find((job) => job.provider === "codex");
    expect(codex?.slot_available).toBe(false);
    expect(codex?.earliest_reset_at).not.toBeNull();
    expect(codex?.alternative_alias).toBe("secondary");
    expect(codex?.restart_hint).toBe("acct run codex secondary -- cospan restart codex-job-1");
    expect(plan.data?.jobs.find((job) => job.provider === "agy"))
      .toMatchObject({ resume_command: "", restart_hint: null });
    expect(plan.data?.earliest_reset_at).toBe(codex?.earliest_reset_at);
    expect(plan.data?.accounts.find((account) => account.provider === "agy")?.available).toBe(true);

    const resumed = await demoInvoke<NodeCallOutcome<JobResumePlan>>("jobs_resume", {
      node_id: "local",
      job_id: "codex-job-1",
    });
    expect(resumed.data?.resume_command).toContain("cospan continue");
    expect(resumed.data?.restart_hint).toContain("cospan restart codex-job-1");
    const missing = await demoInvoke<NodeCallOutcome<JobResumePlan>>("jobs_resume", {
      node_id: "local",
      job_id: "nope",
    });
    expect(missing.ok).toBe(false);

    // 离线设备的作业与唤醒计划如实失败，不编造数据。
    const offline = await demoInvoke<NodeCallOutcome<JobsListData>>("jobs_list", {
      node_id: "ssh:office-linux",
    });
    expect(offline.ok).toBe(false);
    expect(offline.error).toContain("timed out");
  });

  it("reports active sessions and a GCP-billed fallback AGY account", async () => {
    const snapshot = await demoInvoke<NodeSnapshot>("refresh_node", { node_id: "local" });
    const sessions = snapshot.status.data?.active_sessions ?? [];
    expect(sessions.some((session) => session.provider === "agy" && session.interrupted)).toBe(true);
    expect(sessions.some((session) => session.job_id === "codex-job-1")).toBe(true);
    expect(sessions.find((session) => session.interrupted)?.resume_command).toBeNull();
    expect(sessions.filter((session) => !session.interrupted).every((session) => !!session.resume_command)).toBe(true);

    const agy = accountsOf(snapshot).filter((account) => account.provider === "agy");
    const fallback = agy.find((account) => account.alias === "gcp-fallback");
    expect(fallback).toMatchObject({
      auth_method: "business",
      project_id: "my-gcp-project",
      location: "global",
      user_tier: "business",
    });
    const quota = snapshot.quota.data?.agy.find((entry) => entry.alias === "gcp-fallback");
    expect(quota?.billing_note).toBe("GCP project billing (fallback)");
    // 与后端 `quota.rs` 一致：business 账号没有消费级窗口，四个桶全空。
    expect(quota?.buckets).toEqual({
      gemini_5h: null, gemini_weekly: null, third_party_5h: null, third_party_weekly: null,
    });
    expect(quota?.error).toBeNull();

    // 切号结果自带可续聊的会话：抽屉成功后直接给出复制命令，预检则不带。
    const switched = await demoInvoke<NodeCallOutcome<SwitchData>>("switch_codex", {
      request: {
        node_id: "local",
        alias: "secondary",
        scope: "headless-default",
        source_owner: null,
        state_backend: null,
        dry_run: false,
      },
    });
    expect(switched.data?.sessions?.map((session) => session.provider)).toEqual(["codex"]);
    const preview = await demoInvoke<NodeCallOutcome<SwitchData>>("switch_agy", {
      request: { node_id: "local", alias: "spare", force_stop_external: false, dry_run: true },
    });
    expect(preview.data?.sessions).toBeUndefined();
  });

  it("rejects unknown nodes and unknown commands", async () => {
    await expect(
      demoInvoke<NodeSnapshot>("refresh_node", { node_id: "nope" }),
    ).rejects.toThrow("未知设备");
    await expect(demoInvoke("not_a_command")).rejects.toThrow("不支持命令");
  });
});
