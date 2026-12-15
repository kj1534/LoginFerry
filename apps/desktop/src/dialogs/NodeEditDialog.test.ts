import { describe, expect, it } from "vitest";

import type { ManagedNode, NodeTarget } from "../lib/types";
import { findNodeIdCollision, newNodeId } from "./NodeEditDialog";

describe("设备 ID 防覆盖", () => {
  const cases: Array<[string, NodeTarget]> = [
    ["local", { kind: "local" }],
    ["ssh:example.invalid", { kind: "ssh", host: "example.invalid" }],
    ["ssh:demo@example.invalid", { kind: "ssh", user: "demo", host: "example.invalid" }],
    ["wsl:Demo Linux", { kind: "wsl", distribution: "Demo Linux", user: "demo" }],
  ];

  it.each(cases)("新建已存在的 %s 时返回已有设备", (id, target) => {
    const existing: ManagedNode = {
      id, target, name: "演示设备", enabled: true,
      acct_bin: "acct-demo", group: "演示分组", os_hint: "linux",
    };
    expect(newNodeId(target)).toBe(id);
    expect(findNodeIdCollision([existing], newNodeId(target))).toBe(existing);
    expect(findNodeIdCollision([existing], newNodeId(target), "different")).toBe(existing);
  });

  it("编辑原设备或使用未占用的 ID 可以继续", () => {
    const existing: ManagedNode = { id: "local", target: { kind: "local" }, name: "演示设备", enabled: true };
    expect(findNodeIdCollision([existing], "local", existing.id)).toBeUndefined();
    expect(findNodeIdCollision([existing], "ssh:new.example.invalid")).toBeUndefined();
  });
});
