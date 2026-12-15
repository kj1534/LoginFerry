import { ipcCall } from "../lib/ipc";
import { installRemoteAcct, listNodes, probeNodes, upsertNode } from "../lib/api";
import type { DiscoveryCandidate, InstallAcctResult, ManagedNode, ProbeCandidateResult } from "../lib/types";
import { nodeKey, targetKey } from "../state/snapshotMerge";
import { snapshotStore } from "../state/snapshotStore";
import { withNodeLock } from "../state/useNodeLock";

function sameTarget(expected: DiscoveryCandidate, actual: DiscoveryCandidate) {
  return actual.id === expected.id && targetKey(actual.target) === targetKey(expected.target);
}

export async function checkCandidate(candidate: DiscoveryCandidate, node?: ManagedNode) {
  const result = node ? await ipcCall<ProbeCandidateResult>("probe_managed_node", { expected_node: node })
    : (await probeNodes([candidate]))[0];
  if (node?.os_hint === "wsl-windows" && result?.os !== "wsl-windows") throw Error("尚未确认 WSL 可以运行 Windows 程序。");
  if (!result || !sameTarget(candidate, result.candidate)) throw new Error("检查结果与当前设备不符，请重新检查。");
  return result;
}

export async function installCandidate(result: ProbeCandidateResult, managed?: ManagedNode): Promise<InstallAcctResult> {
  const { candidate, os, arch } = result;
  return withNodeLock(managed?.id ?? candidate.id, "安装 acct", async () => {
    const assertCurrent = async () => {
      if (!managed) return;
      const current = (await listNodes()).find(n => n.id === managed.id);
      if (!current || nodeKey(current) !== nodeKey(managed) ||
          targetKey(current.target) !== targetKey(candidate.target)) throw new Error("连接已更改，请重新检查这台设备。");
    };
    await assertCurrent();
    const installed = await installRemoteAcct({ candidate, os, arch: arch ?? null, repo: null, tag: null });
    const probe = installed.probe;
    if ((os === "wsl-windows") !== (probe.os === "wsl-windows") || !sameTarget(candidate, probe.candidate) || !probe.ok || !probe.acct_available || probe.connectivity?.state !== "ready") {
      throw new Error("没有在目标设备确认安装结果，请重新检查。");
    }
    snapshotStore.bumpOperationsVersion();
    if (managed) {
      // 已纳管设备改用刚才验证过的路径，避免继续调用旧 PATH 中的组件。
      await snapshotStore.mutateRoster(async apply => {
        await assertCurrent();
        const saved = await upsertNode({ ...managed, acct_bin: installed.installed_path });
        if (saved.rejected_probe) throw new Error("安装完成，但设备复查未通过。请重新检查程序路径。");
        apply(saved);
      });
      if (managed.enabled) void snapshotStore.refreshNodeState(managed.id);
    }
    return installed;
  });
}
