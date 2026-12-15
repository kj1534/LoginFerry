// 视图只负责组织分区与 Tab 状态；设备编辑 / 移除弹窗由外层 App 统一持有。

import type { DesktopPreferences, ManagedNode } from "../lib/types";
import { usePersistedTab } from "../state/usePersistedTab";
import type { SegmentedOption } from "../ui";
import { SegmentedTabs } from "../ui";
import type { DesktopUpdates } from "../state/desktopUpdates";
import { BackupSection } from "./BackupSection";
import { BatchUpgrade } from "./BatchUpgrade";
import { AutomationPanel } from "./AutomationPanel";
import { UpdateSection } from "./UpdateSection";
import { AnnotationSection } from "./AnnotationTable";
import { DiscoveryPanel } from "./DiscoveryPanel";
import { ManagedNodes } from "./ManagedNodes";
import { OperationLog } from "./OperationLog";
import { PreferencesPanel } from "./PreferencesPanel";

export interface SettingsViewProps {
  updates: DesktopUpdates;
  nodes: ManagedNode[];
  preferences: DesktopPreferences;
  loading: boolean;
  preferencesLoading: boolean;
  preferencesFailed: boolean;
  onUpdatePreferences: (prefs: DesktopPreferences) => Promise<DesktopPreferences>;
  onOpenEditNode: (node: ManagedNode | null) => void;
  onOpenRemoveNode: (node: ManagedNode) => void;
}

const TABS = ["nodes", "automation", "maintenance", "preferences", "operations"] as const;
type SettingsTab = (typeof TABS)[number];

const TAB_KEY = "acct.settingsTab.v1";

const TAB_OPTIONS: ReadonlyArray<SegmentedOption<SettingsTab>> = [
  { value: "nodes", label: "纳管设备" },
  { value: "automation", label: "自动化" },
  { value: "maintenance", label: "维护" },
  { value: "preferences", label: "桌面偏好" },
  { value: "operations", label: "操作记录" },
];

const STACK = { display: "flex", flexDirection: "column", gap: "var(--sp-4)" } as const;

export function SettingsView({
  nodes,
  updates,
  preferences,
  loading,
  preferencesLoading, preferencesFailed,
  onUpdatePreferences,
  onOpenEditNode,
  onOpenRemoveNode,
}: SettingsViewProps) {
  const local = nodes.find(node => node.target.kind === "local" && node.enabled);
  const [tab, setTab] = usePersistedTab<SettingsTab>(TAB_KEY, TABS, "nodes");

  return (
    <div className="main-inner" style={STACK}>
      <div className="view-header">
        <h1>设备与设置</h1>
        <SegmentedTabs panelId="settings-panel"
          label="设置分区"
          value={tab}
          options={TAB_OPTIONS}
          onChange={setTab}
        />
      </div>

      <div role="tabpanel" id="settings-panel" aria-labelledby={"settings-panel-" + tab} tabIndex={0} style={STACK}>
        {tab === "nodes" ? (
          <>
            <ManagedNodes
              nodes={nodes}
              loading={loading}
              onOpenEditNode={onOpenEditNode}
              onOpenRemoveNode={onOpenRemoveNode}
            />
            <DiscoveryPanel nodes={nodes} />
          </>
        ) : null}

        {tab === "automation" && !preferencesFailed && (
          preferencesLoading ? <p role="status">正在读取桌面设置…</p> :
          <AutomationPanel updates={updates} preferences={preferences} onUpdatePreferences={onUpdatePreferences} />
        )}

        {tab === "maintenance" && <>
          <UpdateSection updates={updates} />
          <BatchUpgrade nodes={nodes} />
          {local ? <BackupSection node={local} key={local.id} /> : <p>启用本机后可备份或恢复账号。</p>}
        </>}

        {tab === "preferences" && !preferencesFailed ? (
          <>
            <PreferencesPanel
              preferences={preferences}
              loading={preferencesLoading}
              onUpdatePreferences={onUpdatePreferences}
            />
            {!preferencesLoading && <AnnotationSection path={preferences.magpie_annotations_path} />}
          </>
        ) : null}

        {tab === "operations" ? <OperationLog nodes={nodes} /> : null}
      </div>
    </div>
  );
}
