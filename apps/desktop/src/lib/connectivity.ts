import type { DeviceState, NodeSnapshot } from "./types";

const COPY = {
  ready: { label: "在线", action: "" },
  missing_acct: { label: "缺少 acct", action: "安装 acct，或在编辑设备时指定 acct 程序路径。" },
  unreachable: { label: "连不上设备", action: "确认设备在线、连接地址正确后再试。" },
  acct_error: { label: "acct 读取失败", action: "查看技术详情，修复 acct 后再试。" },
} satisfies Record<DeviceState, { label: string; action: string }>;

export function connectivityCopy(state: DeviceState) {
  return COPY[state];
}

export function deviceActionReason(snapshot: NodeSnapshot | undefined): string | null {
  if (snapshot === undefined) return "先读取这台设备的状态";
  if (snapshot.refreshError) return "上次读取失败，请先刷新设备状态。";
  if (snapshot.connectivity.state === "ready") return null;
  const copy = connectivityCopy(snapshot.connectivity.state);
  return `${copy.label}。${copy.action}`;
}

export function agyServiceName(os: string | null | undefined): string {
  return os === "windows" ? "antigravity-desktop" : "antigravity-cli-daemon.service";
}
