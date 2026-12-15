import { ArrowRightLeft, LayoutGrid, Settings2 } from "lucide-react";
import { useMemo } from "react";
import type { ManagedNode, NodeSnapshot } from "../lib/types";
import { DeviceNavItem } from "./DeviceNavItem";
import { buildDeviceShortIds } from "./shortId";

export type AppRoute = { page: "overview" } | { page: "device"; nodeId: string } | { page: "settings" };

export interface SidebarProps {
  nodes: ManagedNode[];
  snapshots: Record<string, NodeSnapshot>;
  route: AppRoute;
  onNavigate: (route: AppRoute) => void;
}

export function Sidebar({ nodes, snapshots, route, onNavigate }: SidebarProps) {
  const shortIds = useMemo(() => buildDeviceShortIds(nodes), [nodes]);
  const activeNodeId = route.page === "device" ? route.nodeId : null;
  return <aside className="sidebar">
    <div className="sidebar-brand" title="号渡"><span className="brand-mark"><ArrowRightLeft size={19} strokeWidth={2.3} /></span>LoginFerry</div>
    <nav className="sidebar-nav" aria-label="主导航">
      <button type="button" className="sidebar-nav-item" aria-current={route.page === "overview" ? "page" : undefined}
        onClick={() => onNavigate({ page: "overview" })}>
        <LayoutGrid size={17} />全部设备
      </button>
    </nav>
    <div className="sidebar-group-title">我的设备</div>
    <ul className="sidebar-devices">
      {nodes.map(node => <DeviceNavItem key={node.id} node={node} snapshot={snapshots[node.id]}
        shortId={shortIds.get(node.id) ?? ""} active={activeNodeId === node.id}
        onSelect={nodeId => onNavigate({ page: "device", nodeId })} />)}
    </ul>
    <div className="sidebar-footer">
      <button type="button" className="sidebar-nav-item" aria-current={route.page === "settings" ? "page" : undefined}
        onClick={() => onNavigate({ page: "settings" })}>
        <Settings2 size={17} />设备与设置
      </button>
    </div>
  </aside>;
}
