import type { ManagedNode, NodeTarget } from "../lib/types";
import { snapshotStore } from "../state/snapshotStore";

// Rust `NodeTarget::endpoint()` 的原样字符串，只用于 `expected_endpoint` 透传。
// 注意本机返回 `"local"`，界面展示一律走 `endpointLabel()`。
export function rawEndpoint(target: NodeTarget): string {
  if (target.kind === "local") return "local";
  const owner = target.user === undefined ? "" : `${target.user}@`;
  return target.kind === "ssh" ? `${owner}${target.host}` : `wsl://${owner}${target.distribution}`;
}

/** 快照里的最新设备配置：抽屉开着时设备可能被改名或改地址，请求按最新配置发。 */
export function latestNodeOf(nodeId: string): ManagedNode | undefined {
  return snapshotStore.getState().nodes.find((node) => node.id === nodeId);
}

/** `expected_endpoint`：优先取最新连接配置；设备已被移出列表时退回挂载时的配置。 */
export function latestEndpoint(nodeId: string, fallback: NodeTarget): string {
  const latest = latestNodeOf(nodeId);
  const prefix = latest?.os_hint === "wsl-windows" ? "wsl-windows://" : "";
  return prefix + rawEndpoint(latest === undefined ? fallback : latest.target);
}
