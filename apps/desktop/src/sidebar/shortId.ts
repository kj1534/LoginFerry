// 侧栏设备短标识。
//
// 基础标识只有三个：本机 / WSL / SSH。别名里已经出现过的词不再重复；
// 只有当同一种连接方式出现多台设备时，才追加发行版或主机首段做区分。

import { targetKindLabel } from "../copy/glossary";
import type { ManagedNode } from "../lib/types";

/** 取首个片段：WSL 按空白与括号切，SSH 主机再按点号切出主机前缀。 */
function head(value: string, pattern: RegExp): string {
  return value.trim().split(pattern)[0] ?? "";
}

function disambiguator(node: ManagedNode): string {
  switch (node.target.kind) {
    case "wsl":
      return head(node.target.distribution, /[\s（(]/u);
    case "ssh":
      return head(node.target.host, /[\s.@:（(]/u);
    default:
      return "";
  }
}

/** 本机设备同名时退回别名里除基础词以外的首个片段。 */
function nameSegment(node: ManagedNode, base: string): string {
  const needle = base.toLowerCase();
  const parts = node.name.split(/[\s·・|/]+/u);
  return parts.find((part) => part !== "" && !part.toLowerCase().includes(needle)) ?? "";
}

/**
 * 每台设备的右侧短标识。
 *
 * - 只有一台同类设备时：别名已含基础词就不标，否则标基础词；
 * - 同类设备多于一台时：别名已含基础词只标区分段（`Ubuntu`），否则标 `WSL·Ubuntu`；
 * - 区分段仍然撞车时补序号，保证同一列表里的短标识互不相同。
 */
export function buildDeviceShortIds(
  nodes: readonly ManagedNode[],
): Map<string, string> {
  const kindCount = new Map<string, number>();
  for (const node of nodes) {
    kindCount.set(node.target.kind, (kindCount.get(node.target.kind) ?? 0) + 1);
  }

  const result = new Map<string, string>();
  const used = new Map<string, Set<string>>();

  for (const node of nodes) {
    const base = targetKindLabel(node.target);
    const duplicated = (kindCount.get(node.target.kind) ?? 0) > 1;
    const named = node.name.toLowerCase().includes(base.toLowerCase());
    const segment = duplicated ? disambiguator(node) || nameSegment(node, base) : "";

    let label: string;
    if (duplicated && segment !== "") {
      label = named ? segment : `${base}·${segment}`;
    } else {
      label = named ? "" : base;
    }

    if (label !== "") {
      const seen = used.get(node.target.kind) ?? new Set<string>();
      let unique = label;
      let ordinal = 2;
      while (seen.has(unique)) {
        unique = `${label} ${ordinal}`;
        ordinal += 1;
      }
      seen.add(unique);
      used.set(node.target.kind, seen);
      label = unique;
    }

    result.set(node.id, label);
  }

  return result;
}
