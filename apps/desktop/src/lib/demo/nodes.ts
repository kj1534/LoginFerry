import type { DiscoveryCandidate, InstallAcctError, InstallAcctRequest, InstallAcctResult, ManagedNode, ProbeCandidateResult } from "../types";
import { DEMO_HARNESSES, demoConnectivity } from "./fixtures";
import { nodeState } from "./node";
import { findNodeState, recordOperation, requireObject, requireString, snapshotOf } from "./runtime";
import { state } from "./seed";

export function handleNodes(command: string, args: Record<string, unknown>): unknown {
  switch (command) {
    case "list_nodes":
      return [...state.nodes];

    case "upsert_node": {
      const node = requireObject<ManagedNode>(args, "node");
      const index = state.nodes.findIndex((existing) => existing.id === node.id);
      const original = state.nodes[index];
      const changed = !original || JSON.stringify(original.target) !== JSON.stringify(node.target)
        || original.acct_bin !== node.acct_bin || (!original.enabled && node.enabled);
      if (changed && node.target.kind !== "local" && !node.acct_bin && !state.installedAcct.has(node.id)) {
        const [probe] = handleNodes("probe_nodes", { candidates: [{ id: node.id, name: node.name, target: node.target }] }) as ProbeCandidateResult[];
        if (probe && !probe.acct_available) return { nodes: [...state.nodes], snapshot: null, rejected_probe: { ...probe, os: node.os_hint ?? probe.os } };
      }
      if (index >= 0) {
        state.nodes[index] = node;
      } else {
        state.nodes.push(node);
      }
      const existingState = state.nodeStates.get(node.id);
      if (existingState) {
        existingState.node = node;
      } else {
        state.nodeStates.set(
          node.id,
          nodeState(
            node,
            {
              hostname: node.target.kind === "local" ? "demo-host" : node.id,
              os: node.os_hint === "wsl-windows" || node.os_hint === "windows" || node.target.kind === "local" ? "windows" : "linux",
              arch: "x86_64",
            },
            {
              codexAliases: ["primary"],
              agyAliases: ["active"],
              headlessRoot: "C:/Users/demo/.codex-accounts",
            },
          ),
        );
      }
      return { nodes: [...state.nodes], snapshot: null, rejected_probe: null };
    }

    case "delete_node": {
      const nodeId = requireString(args, "node_id");
      findNodeState(nodeId);
      state.nodes = state.nodes.filter((node) => node.id !== nodeId);
      state.nodeStates.delete(nodeId);
      return [...state.nodes];
    }

    case "discover_nodes": {
      const candidates: DiscoveryCandidate[] = [
        { id: "local", name: "Local", target: { kind: "local" } },
        { id: "wsl:Ubuntu", name: "Ubuntu", target: { kind: "wsl", distribution: "Ubuntu" } },
        { id: "ssh:office-linux", name: "office-linux", target: { kind: "ssh", host: "office-linux" } },
        { id: "ssh:lab-win", name: "lab-win", target: { kind: "ssh", host: "lab-win" } },
        { id: "ssh:new-lab", name: "new-lab", target: { kind: "ssh", host: "new-lab" } },
      ];
      return candidates;
    }

    case "probe_managed_node": {
      const node = requireObject<ManagedNode>(args, "expected_node");
      const [result] = handleNodes("probe_nodes", { candidates: [node] }) as ProbeCandidateResult[];
      return result && { ...result, os: node.os_hint ?? result.os };
    }
    case "probe_nodes": {
      const candidates = requireObject<DiscoveryCandidate[]>(args, "candidates");
      return candidates.map<ProbeCandidateResult>((candidate) => {
        const entry = state.nodeStates.get(candidate.id);
        const connectivity = entry === undefined
          ? state.installedAcct.has(candidate.id) ? demoConnectivity("ready")
            : demoConnectivity("missing_acct", "未在该设备上找到 acct")
          : snapshotOf(entry).connectivity;
        const known = connectivity.state === "ready";
        return {
          candidate,
          ok: connectivity.state !== "unreachable",
          connectivity,
          os: candidate.target.kind === "local" ? "windows" : candidate.target.kind === "wsl" ? "wsl" : "linux",
          arch: "x86_64",
          acct_available: known,
          acct_version: known ? "acct 0.2.0" : null,
          acct_bin_hint: known ? (candidate.target.kind === "local" ? state.preferences.local_acct_bin : "acct") : null,
          harnesses: DEMO_HARNESSES[candidate.id] ?? ["codex"],
          error: connectivity.summary,
        };
      });
    }

    case "import_discovered_nodes": {
      const results = requireObject<ProbeCandidateResult[]>(args, "candidates");
      for (const result of results) {
        if (!result.ok || !result.acct_available) {
          continue;
        }
        if (state.nodes.some((node) => node.id === result.candidate.id)) {
          continue;
        }
        handleNodes("upsert_node", { node: {
          id: result.candidate.id, name: result.candidate.name,
          target: result.candidate.target, enabled: true,
        } });
      }
      return [...state.nodes];
    }

    case "install_source": {
      const os = requireString(args, "os");
      const arch = requireString(args, "arch");
      if (!["linux", "wsl", "windows", "wsl-windows"].includes(os)) return null;
      if (state.preferences.release_repo) return "GitHub · " + state.preferences.release_repo;
      return arch === "x86_64" ? "随附离线包 · acct 0.2.0" : null;
    }

    case "install_remote_acct": {
      const request = requireObject<InstallAcctRequest>(args, "request");
      const { candidate } = request;
      const os = request.os ?? (candidate.target.kind === "local" ? "windows" : "linux");
      const windows = os === "windows" || os === "wsl-windows";
      if (!["linux", "wsl", "windows", "wsl-windows"].includes(os) || !["x86_64", "aarch64"].includes(request.arch ?? "x86_64")) {
        throw {
          code: "release_asset_unavailable",
          message: "找不到适用于此设备的 acct 发布包。",
          technical_details: { message: "Demo release asset unavailable", http_status: null,
            exit_code: null, stdout: null, stderr: null },
        } satisfies InstallAcctError;
      }
      const arch = request.arch ?? "x86_64";
      const asset = windows
        ? `acct-${arch}-pc-windows-msvc.zip`
        : `acct-${arch}-unknown-linux-musl.tar.gz`;
      const installed_path = windows
        ? "C:\\Users\\demo\\.local\\bin\\acct.exe"
        : "/home/demo/.local/bin/acct";
      state.installedAcct.add(candidate.id);
      // 与真实 IPC 一致：装完再探一次，回填的就是这台设备的最新结果。
      const probe: ProbeCandidateResult = {
        candidate,
        ok: true,
        os,
        arch,
        connectivity: demoConnectivity("ready"),
        acct_available: true,
        acct_version: "acct 0.2.0",
        acct_bin_hint: installed_path,
        harnesses: DEMO_HARNESSES[candidate.id] ?? ["codex"],
        error: null,
      };
      recordOperation(
        "install_acct",
        { node: { id: candidate.id, name: candidate.name } },
        true,
        `安装 acct 到 ${candidate.name}（${asset}）`,
        null,
      );
      return {
        installed_path,
        version: probe.acct_version,
        probe,
        asset,
        sha256: "0".repeat(64),
      } satisfies InstallAcctResult;
    }
  }
}
