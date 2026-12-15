import { targetKey } from "../state/snapshotMerge";
import type { ManagedNode, NodeTarget } from "../lib/types";

type TargetKind = NodeTarget["kind"];

export function targetOf(kind: TargetKind, host: string, distribution: string, user: string): NodeTarget {
  const owner = user.trim();
  if (kind === "local") return { kind: "local" };
  if (kind === "ssh") {
    const address = host.trim();
    return owner === "" ? { kind: "ssh", host: address } : { kind: "ssh", host: address, user: owner };
  }
  const distro = distribution.trim();
  return owner === ""
    ? { kind: "wsl", distribution: distro }
    : { kind: "wsl", distribution: distro, user: owner };
}

export function newNodeId(target: NodeTarget, os?: string): string {
  if (target.kind === "local") return "local";
  if (target.kind === "wsl") return `wsl:${target.distribution}`;
  return `${os === "wsl-windows" ? "wsl-windows" : "ssh"}:${target.user === undefined ? target.host : `${target.user}@${target.host}`}`;
}

export function findNodeIdCollision(nodes: readonly ManagedNode[], id: string, editingId?: string): ManagedNode | undefined {
  return id === editingId ? undefined : nodes.find((node) => node.id === id);
}

export function findTargetCollision(nodes: readonly ManagedNode[], target: NodeTarget, editingId?: string, os?: string) {
  return nodes.find(n => n.id !== editingId && (n.os_hint === "wsl-windows") === (os === "wsl-windows") && targetKey(n.target).toLowerCase() === targetKey(target).toLowerCase());
}
