import { Monitor, Server, SquareTerminal } from "lucide-react";
import type { ManagedNode, NodeSnapshot } from "../lib/types";
import { deviceVisualStatus } from "../lib/view";
import { usePendingLogin } from "../state/pendingLogin";
import { useSnapshotStore } from "../state/snapshotStore";
import { StatusDot } from "../ui";

export interface DeviceNavItemProps {
  node: ManagedNode;
  snapshot: NodeSnapshot | undefined;
  shortId: string;
  active: boolean;
  onSelect: (nodeId: string) => void;
}

export function DeviceNavItem({ node, snapshot, shortId, active, onSelect }: DeviceNavItemProps) {
  const pending = usePendingLogin(node.id) !== null;
  const reading = useSnapshotStore().readingNodes?.[node.id];
  const status = deviceVisualStatus(snapshot);
  const Icon = node.target.kind === "local" ? Monitor : node.target.kind === "wsl" ? SquareTerminal : Server;
  const caption = shortId.split("·").filter(part => !node.name.toLowerCase().includes(part.toLowerCase())).join(" · ");
  const label = !node.enabled ? "已停用" : pending ? "等待登录" : reading ? "读取中…" : status.label;
  return <li><button type="button" className="sidebar-nav-item sidebar-nav-item--device"
    aria-current={active ? "page" : undefined} onClick={() => onSelect(node.id)}>
    <Icon size={17} />
    <span className="nav-device">
      <span className="sidebar-device-name truncate" title={node.name}>{node.name}</span>
      <span className="device-caption"><StatusDot status={node.enabled ? status.status : "offline"} label={label} />
        {label}{caption && <span className="truncate" title={shortId}>{caption}</span>}</span>
    </span>
  </button></li>;
}
