// 桌面 IPC 底层调用：真实 Tauri 环境直连 `invoke`，浏览器独立预览走内存演示适配器。

import { invoke } from "@tauri-apps/api/core";

import { demoInvoke } from "./demo";
function isBrowserPreview(): boolean {
  return typeof window !== "undefined" && !("__TAURI_INTERNALS__" in window);
}

export function ipcCall<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  if (isBrowserPreview()) return demoInvoke<T>(command, args);
  return args === undefined ? invoke<T>(command) : invoke<T>(command, args);
}
