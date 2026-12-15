import { describe, expect, it, vi } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { deleteNode, serviceCodex, upsertNode } from "../lib/api";
import type { ManagedNode, NodeCallOutcome, SourceOwnerCandidate, SwitchData } from "../lib/types";
import { withNodeLock } from "../state/useNodeLock";
import {
  codexSourceCandidates,
  CUSTOM_SOURCE,
  sourceOwnerLabel,
  sourceSelectValue,
} from "./SwitchAdvancedOptions";
import { stopCodexForPreflight } from "./stopCodexForPreflight";
import { SwitchResult } from "./SwitchResult";
import { switchReducer } from "./switchReducer";
import { outcomeEvent } from "./usePreflight";

describe("Codex desktop stop and recheck", () => {
  const failure: NodeCallOutcome<SwitchData> = {
    ok: false,
    data: null,
    error: "PREFLIGHT_BLOCKED: Codex processes are still running. Close them before switching accounts",
    exit_code: 3,
  };
  const plan: SwitchData = {
    dry_run: true,
    provider: "codex",
    target_alias: "Beta",
    scope: "desktop",
    state_backend: "sqlite",
    actions: [],
    rollback_available: false,
  };

  it.each([null, plan])(
    "offers stop and recheck with the preflight plan %j",
    (data) => {
      const response = { ...failure, data };
      const state = switchReducer(
        { s: "checking", seq: 1, epoch: 0 },
        outcomeEvent(response, 1, 0, "local", { codexDesktop: true }),
      );
      expect(state.s).toBe(data === null ? "error" : "blocked");
      const markup = renderToStaticMarkup(createElement(SwitchResult, {
        state,
        provider: "codex",
        forceStopExternal: false,
        onForceStopExternal: () => {},
        onRecheck: () => {},
        onRecover: () => {},
        recovering: false,
        onStopCodex: () => {},
      }));
      expect(markup).toContain("停止 Codex 并重检");
    },
  );

  it("keeps other conflicts and headless switches on the generic recovery path", () => {
    const nonProcess = { ...failure, error: "PREFLIGHT_BLOCKED: Desktop state changed" };
    expect(outcomeEvent(nonProcess, 1, 0, "local", { codexDesktop: true }))
      .toMatchObject({ err: { recoveryKind: "retry" } });
    expect(outcomeEvent(failure, 1, 0, "local", { codexDesktop: false }))
      .toMatchObject({ err: { recoveryKind: "retry" } });
  });

  it("rejects Stop and its retry when the preflight endpoint is stale", async () => {
    vi.stubGlobal("window", {});
    const node: ManagedNode = {
      id: "codex-stop-retarget-test",
      acct_bin: "/home/demo/.local/bin/acct",
      name: "Test node",
      target: { kind: "ssh", host: "preflight-host", user: "demo" },
      enabled: true,
    };
    const service = (action: "start" | "status") => serviceCodex({ node_id: node.id, action });
    const stop = (endpoint: string) => stopCodexForPreflight(
      node.id, endpoint, (reason, task) => withNodeLock(node.id, reason, task),
    );

    try {
      await upsertNode(node);
      await service("start");
      await upsertNode({ ...node, target: { kind: "ssh", host: "new-host", user: "demo" } });

      for (let attempt = 0; attempt < 2; attempt += 1) {
        await expect(stop("demo@preflight-host")).resolves.toMatchObject({
          detail: expect.stringContaining("连接目标已变更"),
        });
      }
      expect((await service("status")).data?.service.running).toBe(true);
      await expect(stop("demo@new-host")).resolves.toBeNull();
      expect((await service("status")).data?.service.running).toBe(false);
    } finally {
      await deleteNode(node.id);
      vi.unstubAllGlobals();
    }
  });
});

const ALPHA: SourceOwnerCandidate = {
  owner: "owner-alpha",
  alias: "Alpha",
  email: "alpha@example.test",
  local_projects: 2,
  remote_projects: 1,
};

const UNBOUND: SourceOwnerCandidate = {
  owner: "owner-beta",
  alias: null,
  email: null,
  local_projects: 0,
  remote_projects: 3,
};

describe("codexSourceCandidates", () => {
  it("reads the sources array out of service status details", () => {
    expect(codexSourceCandidates({ pids: [7], sources: [ALPHA, UNBOUND] })).toEqual([ALPHA, UNBOUND]);
  });

  it("treats missing or malformed details as no candidates", () => {
    expect(codexSourceCandidates(undefined)).toEqual([]);
    expect(codexSourceCandidates(null)).toEqual([]);
    expect(codexSourceCandidates({ sources: "owner-alpha" })).toEqual([]);
    expect(codexSourceCandidates({ warnings: ["vault unreadable"] })).toEqual([]);
  });

  it("drops entries without an owner instead of rendering an empty option", () => {
    expect(codexSourceCandidates({ sources: [ALPHA, { alias: "Broken" }, null] })).toEqual([ALPHA]);
  });
});

describe("sourceOwnerLabel", () => {
  it("uses the alias when the vault knows one, and counts both project sides", () => {
    expect(sourceOwnerLabel(ALPHA)).toBe("Alpha (alpha@example.test) · 本地 2 / 远端 1");
  });

  it("falls back to the raw owner id and skips the email part", () => {
    expect(sourceOwnerLabel(UNBOUND)).toBe("owner-beta · 本地 0 / 远端 3");
  });
});

describe("sourceSelectValue", () => {
  const sources = [ALPHA, UNBOUND];

  it("keeps the empty default for automatic inference", () => {
    expect(sourceSelectValue("", sources, false)).toBe("");
  });

  it("selects a candidate the user picked", () => {
    expect(sourceSelectValue(ALPHA.owner, sources, false)).toBe(ALPHA.owner);
  });

  it("falls back to manual entry when the owner is not a candidate", () => {
    expect(sourceSelectValue("owner-typed", sources, false)).toBe(CUSTOM_SOURCE);
    expect(sourceSelectValue("owner-typed", [], false)).toBe(CUSTOM_SOURCE);
  });

  it("stays on manual entry after the user clears the text field", () => {
    expect(sourceSelectValue("", sources, true)).toBe(CUSTOM_SOURCE);
    expect(sourceSelectValue(ALPHA.owner, sources, true)).toBe(CUSTOM_SOURCE);
  });
});
