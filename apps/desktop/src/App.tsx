// 应用装配层：快照、路由、桌面偏好与浮层开关都收在这里，视图本身只收数据与回调。

import { useCallback, useEffect, useState } from "react";

import { AppShell } from "./app/AppShell";
import { AppOverlays } from "./app/overlays";
import type { OpenSwitch } from "./app/overlays";
import { useAppRoute } from "./app/router";
import { usePreferences } from "./state/preferences";
import { useAutomation } from "./state/useAutomation";
import { useDesktopUpdates } from "./state/desktopUpdates";
import { nodeKey } from "./state/snapshotMerge";
import { deleteNode, listNodes } from "./lib/api";
import type { AccountProvider, AccountScope, DesktopPreferences, ManagedNode } from "./lib/types";
import type { SwitchTarget } from "./lib/view";
import { OverviewView } from "./overview";
import { SettingsView } from "./settings";
import { recoveryBannerKeys } from "./state/issueKeys";
import { snapshotStore, useSnapshotStore } from "./state/snapshotStore";
import { withNodeLock } from "./state/useNodeLock";
import { Button, InlineNotice } from "./ui";


/** 后端 `DesktopPreferences::default()` 的镜像：偏好还没读回来时先用它渲染。 */
const FALLBACK_PREFERENCES: DesktopPreferences = {
  local_acct_bin: null,
  magpie_annotations_path: null,
  default_quota_timeout_secs: 120,
  // 与 Rust `DesktopPreferences::default()` 一致：离线回退默认关。
  offline_codex_fallback: false,
  chrome_profile_overrides: {},
};

export default function App() {
  const { route, navigate } = useAppRoute();
  const {
    nodes,
    snapshots,

    backgroundNotice,
    loading,
    refreshing,
    fleetError,
  } = useSnapshotStore();
  const { preferences, loading: preferencesLoading, error: preferencesError, save: savePreferences, retry } =
    usePreferences(FALLBACK_PREFERENCES);
  const updates = useDesktopUpdates(preferencesLoading || preferencesError ? undefined : preferences.check_updates ?? true);
  useAutomation(preferences, loading || preferencesLoading || preferencesError);
  const [issueRequest, setIssueRequest] = useState(0);
  const [opsExpanded, setOpsExpanded] = useState<boolean | null>(false);
  const [switchTarget, setSwitchTarget] = useState<OpenSwitch | null>(null);
  const [addTarget, setAddTarget] = useState<{ node: ManagedNode; provider: AccountProvider; scope: AccountScope } | null>(null);
  const [warmup, setWarmup] = useState<ManagedNode | null>(null);
  const openWarmup = (id: string) => setWarmup(nodes.find(n => n.id === id) ?? null);
  const [editNode, setEditNode] = useState<{ node: ManagedNode | null } | null>(null);
  const [removeNode, setRemoveNode] = useState<ManagedNode | null>(null);

  useEffect(() => {
    void snapshotStore.refreshAllState();
  }, []);

  const refreshNode = snapshotStore.refreshNodeState;

  /** 写操作收口：定向刷新该设备，并让已打开的操作记录重读。 */
  const afterWrite = useCallback((nodeId: string) => {
    snapshotStore.bumpOperationsVersion();
    void snapshotStore.refreshNodeState(nodeId);
  }, []);

  const removeDevice = async (node: ManagedNode): Promise<void> => {
    await withNodeLock(node.id, "移除设备", async () => {
      await snapshotStore.mutateRoster(async apply => {
        const latest = (await listNodes()).find(n => n.id === node.id);
        if (!latest || nodeKey(latest) !== nodeKey(node)) throw new Error("设备已更改，请刷新后重新确认移除。");
        apply({ nodes: await deleteNode(node.id), snapshot: null });
      });
      snapshotStore.bumpOperationsVersion();
      setRemoveNode(null);
      if (route.page === "device" && route.nodeId === node.id) {
        navigate({ page: "overview" });
      }
    });
  };

  const openSwitch = (target: SwitchTarget) => setSwitchTarget({ ...target, openNonce: Date.now() });
  const openOpsBar = () => { setIssueRequest(n => n + 1); setOpsExpanded(true); };
  const activeNode =
    route.page === "device" ? (nodes.find((node) => node.id === route.nodeId) ?? null) : null;
  const suppressedKeys =
    activeNode === null ? new Set<string>() : recoveryBannerKeys(activeNode.id, snapshots);

  const view =
    route.page === "settings" ? (
      <SettingsView
        updates={updates}
        nodes={nodes}
        preferences={preferences}
        loading={loading}
        preferencesLoading={preferencesLoading} preferencesFailed={preferencesError}
        onUpdatePreferences={savePreferences}
        onOpenEditNode={(node) => setEditNode({ node })}
        onOpenRemoveNode={setRemoveNode}
      />
    ) : (
      <OverviewView key={activeNode?.id ?? "all"} nodeId={route.page === "device" ? route.nodeId : null}
        preferences={preferences}
        onUpdatePreferences={(next) => savePreferences(next).then(() => undefined)}
        onOpenSwitch={openSwitch}
        onOpenAddAccount={(node, provider, scope = "desktop") => setAddTarget({ node, provider, scope })}
        onOpenWarmup={openWarmup}
        onEditNode={(node) => setEditNode({ node })}
        onOpenOpsBar={openOpsBar}
        onOpenDevice={(nodeId) => navigate({ page: "device", nodeId })}
        onOpenSettings={() => navigate({ page: "settings" })}
      />
    );

  return (
    <>
      <AppShell
        nodes={nodes}
        snapshots={snapshots}
        route={route}
        onNavigate={navigate}
        issueRequest={issueRequest} opsExpanded={opsExpanded}
        onOpsExpandedChange={setOpsExpanded}
        suppressedKeys={suppressedKeys}
        onRefreshNode={refreshNode}
        backgroundNotice={backgroundNotice}
        onClearBackgroundNotice={snapshotStore.clearBackgroundNotice}
      >
        {fleetError ? (
          <InlineNotice tone="warn" action={<Button disabled={refreshing} onClick={() => void snapshotStore.refreshAllState()}>重试</Button>}>
            设备列表读取失败。
          </InlineNotice>
        ) : null}
        {!preferencesError ? null : (
          <div style={{ padding: "var(--sp-4) var(--sp-6) 0" }}>
            <InlineNotice tone="warn" action={<Button disabled={preferencesLoading} onClick={retry}>重新读取</Button>}>桌面偏好读取失败，暂时无法保存设置。</InlineNotice>
          </div>
        )}
        {fleetError && !nodes.length && route.page !== "settings" ? null : view}
      </AppShell>

      <AppOverlays
        nodes={nodes}
        snapshots={snapshots}
        switchTarget={switchTarget}
        onCloseSwitch={() => setSwitchTarget(null)}
        onSwitched={nodeId => {
          snapshotStore.bumpOperationsVersion();
          void snapshotStore.refreshNodeState(nodeId);
        }}
        addTarget={addTarget}
        onCloseAdd={() => setAddTarget(null)}
        onAdded={afterWrite}
        warmupTarget={warmup}
        onCloseWarmup={() => setWarmup(null)}
        onWarmupFinished={afterWrite}
        editNode={editNode}
        onCloseEdit={() => setEditNode(null)}
        onSavedEdit={(nodeId) => {
          if (editNode?.node === null) navigate({ page: "device", nodeId });
          snapshotStore.bumpOperationsVersion();
          setEditNode(null);
        }}
        removeNode={removeNode}
        onCloseRemove={() => setRemoveNode(null)}
        onRemove={removeDevice}
      />
    </>
  );
}
