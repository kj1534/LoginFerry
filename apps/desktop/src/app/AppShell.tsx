import type { RefreshNode } from "../state/snapshotMerge";
// 应用外壳：L 形外框（左侧栏 + 底部运维栏）包住当前视图。
//
// 外壳只负责摆放，不持有数据：快照、路由与浮层状态都由 `App.tsx` 统一装配。

import type { ReactNode } from "react";

import type { ManagedNode, NodeSnapshot } from "../lib/types";
import { OpsBar } from "../opsbar";
import type { AppRoute } from "../sidebar";
import { Sidebar } from "../sidebar";
import type { BackgroundNotice } from "../state/snapshotMerge";

export interface AppShellProps {
  nodes: ManagedNode[];
  snapshots: Record<string, NodeSnapshot>;
  route: AppRoute;
  onNavigate: (route: AppRoute) => void;
  /** 运维栏的用户开合偏好；`null` 表示按异常自动决定。 */
  issueRequest: number;
  opsExpanded: boolean | null;
  onOpsExpandedChange: (next: boolean | null) => void;
  /** 已被工作台顶部横幅承载的异常键，运维栏不再重复弹出。 */
  suppressedKeys: ReadonlySet<string>;
  onRefreshNode: RefreshNode;
  /** 后台写操作的完成提示：运维栏顶部一条，可关闭。 */
  backgroundNotice: BackgroundNotice | null;
  onClearBackgroundNotice: () => void;
  children: ReactNode;
}

export function AppShell({
  nodes,
  snapshots,
  route,
  onNavigate,
  issueRequest, opsExpanded,
  onOpsExpandedChange,
  suppressedKeys,
  onRefreshNode,
  backgroundNotice,
  onClearBackgroundNotice,
  children,
}: AppShellProps) {
  const activeNodeId = route.page === "device" ? route.nodeId : null;

  return (
    <div className="app-shell">
      <a href="#main-content" className="skip-link" onClick={event => { event.preventDefault(); document.getElementById("main-content")?.focus(); }}>
        跳到主要内容
      </a>

      <Sidebar
        nodes={nodes}
        snapshots={snapshots}
        route={route}
        onNavigate={onNavigate}
      />

      <main className="main-pane" id="main-content" tabIndex={-1}>
        {children}
      </main>

      <div className="ops-bar-shell">
        <OpsBar
          nodes={nodes}
          snapshots={snapshots}
          activeNodeId={activeNodeId}
          suppressedKeys={suppressedKeys}
          issueRequest={issueRequest} userExpanded={opsExpanded}
          onUserExpandedChange={onOpsExpandedChange}
          onRefreshNode={onRefreshNode}
          backgroundNotice={backgroundNotice}
          onClearBackgroundNotice={onClearBackgroundNotice}
        />
      </div>
    </div>
  );
}
